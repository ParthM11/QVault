//! WebAssembly bindings for QVault browser-side cryptography.
//!
//! This crate exposes the `.qvault` container format and the pure-Rust
//! cryptographic provider to JavaScript via `wasm-bindgen`. All
//! cryptographic operations run entirely inside the WebAssembly sandbox in
//! the user's browser; no key material or plaintext ever leaves the client.
//!
//! The crate only contains code when compiled for `wasm32`; on other targets
//! it is an empty library so workspace-wide `cargo check`/`clippy`/`test`
//! remain unaffected.

#![cfg(target_arch = "wasm32")]

use qvault_container::{self, ContainerInfo, DecryptSummary, EncryptOptions, SignatureRequest};
use qvault_core::algorithm::AsymmetricAlgorithm;
use qvault_core::key::{PrivateKey, PublicKey};
use qvault_core::provider::CryptoProvider;
use qvault_provider::PureRustProvider;
use wasm_bindgen::prelude::*;

fn provider() -> PureRustProvider {
    PureRustProvider::new()
}

fn js_error(error: impl std::fmt::Display) -> JsError {
    JsError::new(&error.to_string())
}

fn parse_algorithm(name: &str) -> Result<AsymmetricAlgorithm, JsError> {
    match name {
        "ml-kem-768" | "ML-KEM-768" => Ok(AsymmetricAlgorithm::MlKem768),
        "ml-dsa-65" | "ML-DSA-65" => Ok(AsymmetricAlgorithm::MlDsa65),
        "slh-dsa-sha2-128s" | "SLH-DSA-SHA2-128s" => Ok(AsymmetricAlgorithm::SlhDsaSha2_128s),
        other => Err(JsError::new(&format!("unsupported algorithm: {other}"))),
    }
}

fn algorithm_name(algorithm: AsymmetricAlgorithm) -> &'static str {
    match algorithm {
        AsymmetricAlgorithm::MlKem768 => "ml-kem-768",
        AsymmetricAlgorithm::MlDsa65 => "ml-dsa-65",
        AsymmetricAlgorithm::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
    }
}

fn bytes_to_u8_array(bytes: &[u8]) -> js_sys::Uint8Array {
    js_sys::Uint8Array::from(bytes)
}

fn set_field(obj: &js_sys::Object, name: &str, value: &JsValue) -> Result<(), JsError> {
    match js_sys::Reflect::set(obj, &JsValue::from_str(name), value) {
        Ok(true) => Ok(()),
        Ok(false) => Err(js_error("failed to set result field")),
        Err(e) => Err(js_error(format!("failed to build result object: {e:?}"))),
    }
}

/// Returns the name of the active cryptographic provider.
#[wasm_bindgen]
pub fn provider_name() -> String {
    provider().name().to_owned()
}

/// Generates an asymmetric key pair.
///
/// `algorithm` is one of `"ml-kem-768"`, `"ml-dsa-65"`, or
/// `"slh-dsa-sha2-128s"`. Returns `{ algorithm, publicKey, privateKey }`
/// where the keys are `Uint8Array`s of raw provider-encoded key material.
/// The private key bytes exist only in this call's return value; callers
/// MUST keep them client-side and SHOULD protect them before persisting.
#[wasm_bindgen]
pub fn generate_keypair(algorithm: &str) -> Result<JsValue, JsError> {
    let algorithm = parse_algorithm(algorithm)?;
    let pair = provider()
        .generate_key_pair(algorithm)
        .map_err(|e| js_error(format!("key generation failed: {e}")))?;

    let obj = js_sys::Object::new();
    set_field(
        &obj,
        "algorithm",
        &JsValue::from_str(algorithm_name(algorithm)),
    )?;
    set_field(
        &obj,
        "publicKey",
        &bytes_to_u8_array(&pair.public.der).into(),
    )?;
    set_field(
        &obj,
        "privateKey",
        &bytes_to_u8_array(pair.private.der()).into(),
    )?;
    Ok(obj.into())
}

/// Encrypts `plaintext` into a `.qvault` container.
///
/// `recipient_public_key` is the raw ML-KEM-768 encapsulation key bytes.
/// `sign_algorithm` may be empty for no signature, or `"ml-dsa-65"` /
/// `"slh-dsa-sha2-128s"` with `sign_private_key`/`sign_public_key` set.
/// `chunk_size` of `0` selects the format default.
///
/// Returns the complete `.qvault` container as a `Uint8Array`.
#[wasm_bindgen]
pub fn encrypt_container(
    plaintext: &[u8],
    recipient_public_key: &[u8],
    filename: &str,
    comment: &str,
    chunk_size: u32,
    sign_algorithm: &str,
    sign_private_key: &[u8],
    sign_public_key: &[u8],
) -> Result<Vec<u8>, JsError> {
    let provider = provider();
    let recipient = PublicKey {
        algorithm: AsymmetricAlgorithm::MlKem768,
        der: recipient_public_key.to_vec(),
    };

    let signer = if sign_algorithm.is_empty() {
        None
    } else {
        let algorithm = parse_algorithm(sign_algorithm)?;
        if !algorithm.is_signature() {
            return Err(JsError::new(
                "signing algorithm must be a signature algorithm",
            ));
        }
        Some(SignatureRequest {
            algorithm,
            private_key: PrivateKey::new(algorithm, sign_private_key.to_vec()),
            public_key: PublicKey {
                algorithm,
                der: sign_public_key.to_vec(),
            },
        })
    };

    let mut options = EncryptOptions {
        signer,
        filename: (!filename.is_empty()).then(|| filename.to_owned()),
        comment: (!comment.is_empty()).then(|| comment.to_owned()),
        ..EncryptOptions::default()
    };
    if chunk_size != 0 {
        options.chunk_size = chunk_size;
    }

    let mut output = Vec::new();
    qvault_container::encrypt(
        &provider,
        &recipient,
        plaintext,
        plaintext.len() as u64,
        &options,
        &mut output,
    )
    .map_err(|e| js_error(format!("encryption failed: {e}")))?;
    Ok(output)
}

/// Decrypts and verifies a `.qvault` container.
///
/// `private_key` is the raw ML-KEM-768 decapsulation-key seed bytes.
/// Returns `{ plaintext, filename, comment, signatureVerified }` where
/// `plaintext` is a `Uint8Array`. Throws if authentication or signature
/// verification fails — plaintext is never returned for invalid containers.
#[wasm_bindgen]
pub fn decrypt_container(container: &[u8], private_key: &[u8]) -> Result<JsValue, JsError> {
    let provider = provider();
    let recipient = PrivateKey::new(AsymmetricAlgorithm::MlKem768, private_key.to_vec());

    let mut output = Vec::new();
    let summary: DecryptSummary =
        qvault_container::decrypt(&provider, &recipient, container, &mut output)
            .map_err(|e| js_error(format!("decryption failed: {e}")))?;

    let obj = js_sys::Object::new();
    set_field(&obj, "plaintext", &bytes_to_u8_array(&output).into())?;
    set_field(
        &obj,
        "signatureVerified",
        &JsValue::from_bool(matches!(
            summary.signature,
            qvault_container::SignatureStatus::Verified { .. }
        )),
    )?;
    if let Some(filename) = summary.filename {
        set_field(&obj, "filename", &JsValue::from_str(&filename))?;
    }
    if let Some(comment) = summary.comment {
        set_field(&obj, "comment", &JsValue::from_str(&comment))?;
    }
    Ok(obj.into())
}

/// Inspects a `.qvault` container header without decrypting it.
///
/// Returns `{ formatVersion, signatureAlgorithm, chunkSize,
/// recipientFingerprint }`.
#[wasm_bindgen]
pub fn inspect_container(container: &[u8]) -> Result<JsValue, JsError> {
    let mut reader = container;
    let info: ContainerInfo = qvault_container::inspect(&mut reader)
        .map_err(|e| js_error(format!("inspection failed: {e}")))?;

    let obj = js_sys::Object::new();
    set_field(
        &obj,
        "formatVersion",
        &JsValue::from_f64(f64::from(info.format_version)),
    )?;
    set_field(
        &obj,
        "signatureAlgorithm",
        &info
            .signature_algorithm
            .map(|a| JsValue::from_str(algorithm_name(a)))
            .unwrap_or(JsValue::NULL),
    )?;
    set_field(
        &obj,
        "chunkSize",
        &JsValue::from_f64(f64::from(info.chunk_size)),
    )?;
    set_field(
        &obj,
        "recipientFingerprint",
        &bytes_to_u8_array(&info.recipient_fingerprint).into(),
    )?;
    Ok(obj.into())
}

/// Computes the SHA-384 fingerprint of an encoded public key.
///
/// Returns the 48-byte fingerprint as a `Uint8Array`.
#[wasm_bindgen]
pub fn key_fingerprint(public_key: &[u8]) -> Result<Vec<u8>, JsError> {
    // The fingerprint is algorithm-agnostic: SHA-384 of the key encoding.
    provider()
        .sha384(public_key)
        .map(|d| d.to_vec())
        .map_err(|e| js_error(format!("fingerprint failed: {e}")))
}

/// Signs `message` with a signature private key.
///
/// `algorithm` is `"ml-dsa-65"` or `"slh-dsa-sha2-128s"`. Returns the raw
/// signature bytes as a `Uint8Array`.
#[wasm_bindgen]
pub fn sign_message(
    message: &[u8],
    private_key: &[u8],
    algorithm: &str,
) -> Result<Vec<u8>, JsError> {
    let algorithm = parse_algorithm(algorithm)?;
    let private_key = PrivateKey::new(algorithm, private_key.to_vec());
    provider()
        .sign(&private_key, algorithm, message)
        .map_err(|e| js_error(format!("signing failed: {e}")))
}

/// Verifies a signature over `message`.
///
/// `algorithm` is `"ml-dsa-65"` or `"slh-dsa-sha2-128s"`. Returns `true`
/// only if the signature is valid for the given public key and message.
#[wasm_bindgen]
pub fn verify_message(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    algorithm: &str,
) -> Result<bool, JsError> {
    let algorithm = parse_algorithm(algorithm)?;
    let public_key = PublicKey {
        algorithm,
        der: public_key.to_vec(),
    };
    provider()
        .verify(&public_key, algorithm, message, signature)
        .map_err(|e| js_error(format!("verification failed: {e}")))
}
