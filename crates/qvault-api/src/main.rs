//! `qvault-api` server binary.
//!
//! Serves the QVault REST API (public-key operations only). Configuration
//! via environment variables:
//!
//! - `QVVAULT_API_TOKEN` — bearer token required on all `/v1/*` requests.
//!   If unset, authentication is disabled (development only).
//! - `QVVAULT_API_ADDR` — bind address (default `127.0.0.1:8080`).

use qvault_api::{router, AppState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = std::env::var("QVVAULT_API_TOKEN").ok();
    let addr = std::env::var("QVVAULT_API_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());

    let state = AppState::new(token.as_deref());
    if !state.auth_enabled() {
        eprintln!("warning: QVVAULT_API_TOKEN is not set; API authentication is DISABLED");
    }

    let app = router(state);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    eprintln!("qvault-api listening on {addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
