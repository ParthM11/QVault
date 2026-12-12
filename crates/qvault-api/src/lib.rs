//! QVault REST API integration layer.
//!
//! The API exposes only operations that require **public** key material or
//! no key material at all. It must not accept private keys or plaintext
//! files for server-side cryptographic processing — requests containing
//! such fields are rejected outright. See `docs/api.md` for the endpoint
//! reference and `THREAT_MODEL.md` for the security rationale.

use axum::extract::{rejection::BytesRejection, FromRequest, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use qvault::{AsymmetricAlgorithm, QVault};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tower_http::limit::RequestBodyLimitLayer;

/// Maximum accepted request body size (base64-encoded payloads inflate ~33%).
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Field names that must never appear in API requests.
const FORBIDDEN_FIELDS: &[&str] = &[
    "private_key",
    "privateKey",
    "private-key",
    "privatekey",
    "plaintext",
    "secret",
    "passphrase",
    "password",
];

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    sdk: QVault,
    /// SHA-256 of the expected bearer token; `None` disables auth (dev only).
    token_hash: Option<[u8; 32]>,
}

impl AppState {
    /// Creates state. `token` is the expected bearer token; `None` leaves
    /// authentication disabled and should only be used in development.
    pub fn new(token: Option<&str>) -> Self {
        Self {
            sdk: QVault::new(),
            token_hash: token.map(|t| Sha256::digest(t.as_bytes()).into()),
        }
    }

    /// Whether bearer-token authentication is enforced.
    pub fn auth_enabled(&self) -> bool {
        self.token_hash.is_some()
    }
}

/// Builds the API router with body limit and auth middleware applied.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/algorithms", get(algorithms))
        .route("/v1/inspect", post(inspect))
        .route("/v1/verify", post(verify))
        .route("/v1/fingerprint", post(fingerprint))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn algorithms(State(state): State<AppState>) -> Json<Value> {
    let sdk = state.sdk;
    Json(json!({
        "provider": sdk.provider_name(),
        "asymmetric_algorithms": ["ml-kem-768", "ml-dsa-65", "slh-dsa-sha2-128s"],
        "signature_algorithms": ["ml-dsa-65", "slh-dsa-sha2-128s"],
        "kem_algorithms": ["ml-kem-768"],
        "operations": ["inspect", "verify", "fingerprint"],
        "notes": "This API intentionally does not expose encrypt, decrypt, or key generation: it must never process private keys or plaintext files server-side.",
    }))
}

fn decode_b64(field: &str, value: &str) -> Result<Vec<u8>, ApiError> {
    B64.decode(value)
        .map_err(|_| ApiError::bad_request(format!("{field} is not valid base64")))
}

fn parse_algorithm(name: &str) -> Result<AsymmetricAlgorithm, ApiError> {
    match name {
        "ml-kem-768" | "ML-KEM-768" => Ok(AsymmetricAlgorithm::MlKem768),
        "ml-dsa-65" | "ML-DSA-65" => Ok(AsymmetricAlgorithm::MlDsa65),
        "slh-dsa-sha2-128s" | "SLH-DSA-SHA2-128s" => Ok(AsymmetricAlgorithm::SlhDsaSha2_128s),
        other => Err(ApiError::bad_request(format!(
            "unsupported algorithm: {other}"
        ))),
    }
}

fn algorithm_name(algorithm: AsymmetricAlgorithm) -> &'static str {
    match algorithm {
        AsymmetricAlgorithm::MlKem768 => "ml-kem-768",
        AsymmetricAlgorithm::MlDsa65 => "ml-dsa-65",
        AsymmetricAlgorithm::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
    }
}

/// Recursively rejects request bodies containing forbidden field names.
fn reject_forbidden_fields(value: &Value, path: &str) -> Result<(), ApiError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let child_path = format!("{path}.{key}");
                if FORBIDDEN_FIELDS.iter().any(|f| key.eq_ignore_ascii_case(f)) {
                    return Err(ApiError::bad_request(format!(
                        "field '{child_path}' is not accepted: this API must not process private keys or plaintext files server-side"
                    )));
                }
                reject_forbidden_fields(child, &child_path)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                reject_forbidden_fields(child, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Extracts a JSON body while enforcing the forbidden-field policy.
struct JsonBody(Value);

impl<S> FromRequest<S> for JsonBody
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|e: BytesRejection| ApiError::bad_request(e.body_text()))?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))?;
        reject_forbidden_fields(&value, "$")?;
        Ok(Self(value))
    }
}

#[derive(Deserialize)]
struct InspectRequest {
    /// Base64-encoded `.qvault` container bytes.
    container: String,
}

async fn inspect(
    State(state): State<AppState>,
    JsonBody(body): JsonBody,
) -> Result<Json<Value>, ApiError> {
    let req: InspectRequest = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("invalid request: {e}")))?;
    let container = decode_b64("container", &req.container)?;

    let info = state
        .sdk
        .inspect(&container)
        .map_err(|e| ApiError::unprocessable(format!("inspection failed: {e}")))?;

    Ok(Json(json!({
        "format_version": info.format_version,
        "signature_algorithm": info.signature_algorithm.map(algorithm_name),
        "chunk_size": info.chunk_size,
        "recipient_fingerprint": hex(&info.recipient_fingerprint),
    })))
}

#[derive(Deserialize)]
struct VerifyRequest {
    /// Signature algorithm name.
    algorithm: String,
    /// Base64-encoded message bytes.
    message: String,
    /// Base64-encoded signature bytes.
    signature: String,
    /// Base64-encoded public key bytes.
    public_key: String,
}

async fn verify(
    State(state): State<AppState>,
    JsonBody(body): JsonBody,
) -> Result<Json<Value>, ApiError> {
    let req: VerifyRequest = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("invalid request: {e}")))?;
    let algorithm = parse_algorithm(&req.algorithm)?;
    if !algorithm.is_signature() {
        return Err(ApiError::bad_request(
            "algorithm must be a signature algorithm",
        ));
    }

    let message = decode_b64("message", &req.message)?;
    let signature = decode_b64("signature", &req.signature)?;
    let public_key = decode_b64("public_key", &req.public_key)?;

    let valid = state
        .sdk
        .verify(&message, &signature, &public_key, algorithm)
        .map_err(|e| ApiError::unprocessable(format!("verification failed: {e}")))?;

    Ok(Json(json!({ "valid": valid })))
}

#[derive(Deserialize)]
struct FingerprintRequest {
    /// Base64-encoded public key bytes.
    public_key: String,
}

async fn fingerprint(
    State(state): State<AppState>,
    JsonBody(body): JsonBody,
) -> Result<Json<Value>, ApiError> {
    let req: FingerprintRequest = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("invalid request: {e}")))?;
    let public_key = decode_b64("public_key", &req.public_key)?;

    let fingerprint = state
        .sdk
        .key_fingerprint(&public_key)
        .map_err(|e| ApiError::unprocessable(format!("fingerprint failed: {e}")))?;

    Ok(Json(json!({ "fingerprint": hex(&fingerprint) })))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// API error type rendered as a JSON `{ "error": "..." }` response.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: "missing or invalid bearer token".to_owned(),
        }
    }

    fn unprocessable(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

/// Bearer-token authentication middleware.
///
/// When `QVAULT_API_TOKEN` (legacy `QVVAULT_API_TOKEN`) is configured, every request must carry
/// `Authorization: Bearer <token>`. Comparison is constant-time over the
/// SHA-256 digests so token length and content do not leak through timing.
async fn auth_middleware(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let Some(expected) = state.token_hash else {
        return next.run(request).await;
    };

    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| {
            let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
            digest.ct_eq(&expected).into()
        });

    if authorized {
        next.run(request).await
    } else {
        ApiError::unauthorized().into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn app(token: Option<&str>) -> Router {
        router(AppState::new(token))
    }

    async fn post_json(router: &Router, path: &str, body: &str) -> (StatusCode, Value) {
        let response = router
            .clone()
            .oneshot(
                Request::post(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_owned()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    #[tokio::test]
    async fn health_is_public() {
        let (status, body) = {
            let response = app(None)
                .oneshot(Request::get("/health").body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        };
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
    }

    #[tokio::test]
    async fn algorithms_lists_public_operations() {
        let response = app(None)
            .oneshot(Request::get("/v1/algorithms").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn auth_rejects_missing_and_wrong_tokens() {
        let router = app(Some("s3cret"));

        let response = router
            .clone()
            .oneshot(Request::get("/v1/algorithms").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = router
            .clone()
            .oneshot(
                Request::get("/v1/algorithms")
                    .header(header::AUTHORIZATION, "Bearer wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = router
            .clone()
            .oneshot(
                Request::get("/v1/algorithms")
                    .header(header::AUTHORIZATION, "Bearer s3cret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn forbidden_fields_are_rejected() {
        let router = app(None);
        for field in ["private_key", "plaintext", "passphrase"] {
            let body = format!(
                r#"{{"algorithm":"ml-dsa-65","message":"","signature":"","public_key":"","{field}":"eA=="}}"#
            );
            let (status, json) = post_json(&router, "/v1/verify", &body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "field {field}");
            assert!(json["error"].as_str().unwrap().contains("not accepted"));
        }
    }

    #[tokio::test]
    async fn nested_forbidden_fields_are_rejected() {
        let router = app(None);
        let (status, _) = post_json(
            &router,
            "/v1/inspect",
            r#"{"container":"eA==","extra":{"privateKey":"eA=="}}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn invalid_base64_is_rejected() {
        let router = app(None);
        let (status, _) = post_json(
            &router,
            "/v1/fingerprint",
            r#"{"public_key":"!!!not-base64!!!"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
