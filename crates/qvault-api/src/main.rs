//! `qvault-api` server binary.
//!
//! Serves the QVault REST API (public-key operations only). Configuration
//! via environment variables:
//!
//! - `QVAULT_API_TOKEN` — bearer token required on all `/v1/*` requests.
//!   If unset, authentication is disabled (development only).
//! - `QVAULT_API_ADDR` — bind address (default `127.0.0.1:8080`).
//!
//! The legacy double-V spellings (`QVVAULT_API_TOKEN`, `QVVAULT_API_ADDR`)
//! are still accepted for backward compatibility.

use qvault_api::{router, AppState};

fn env_var(name: &str) -> Option<String> {
    // Accept the legacy double-V spelling as a fallback.
    let legacy = name.replacen("QVAULT_", "QVVAULT_", 1);
    std::env::var(name)
        .ok()
        .or_else(|| std::env::var(&legacy).ok())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = env_var("QVAULT_API_TOKEN");
    let addr = env_var("QVAULT_API_ADDR").unwrap_or_else(|| "127.0.0.1:8080".to_owned());

    let state = AppState::new(token.as_deref());
    if !state.auth_enabled() {
        eprintln!("warning: QVAULT_API_TOKEN is not set; API authentication is DISABLED");
    }

    let app = router(state);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    eprintln!("qvault-api listening on {addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
