//! End-to-end tests for the QVault WASM API surface.
//!
//! These run under `wasm-bindgen-test` on `wasm32-unknown-unknown` and
//! exercise the same code path the browser uses: pure-Rust provider +
//! `.qvault` container encrypt/decrypt/sign/verify.

#![cfg(target_arch = "wasm32")]

use qvault_wasm::*;
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::*;

fn u8_field(obj: &JsValue, name: &str) -> Vec<u8> {
    let value = js_sys::Reflect::get(obj, &JsValue::from_str(name)).unwrap();
    let array: js_sys::Uint8Array = value.unchecked_into();
    array.to_vec()
}

fn keypair(algorithm: &str) -> (Vec<u8>, Vec<u8>) {
    let pair = generate_keypair(algorithm).unwrap();
    (u8_field(&pair, "publicKey"), u8_field(&pair, "privateKey"))
}

#[wasm_bindgen_test]
fn provider_name_is_pure_rust() {
    assert!(provider_name().contains("pure-Rust"));
}

#[wasm_bindgen_test]
fn ml_kem_encrypt_decrypt_roundtrip() {
    let (public_key, private_key) = keypair("ml-kem-768");
    let plaintext = b"qvault wasm roundtrip payload".repeat(500);

    let container = encrypt_container(
        &plaintext,
        &public_key,
        "roundtrip.bin",
        "wasm test",
        0,
        "",
        &[],
        &[],
    )
    .unwrap();

    let result = decrypt_container(&container, &private_key).unwrap();
    let decrypted = u8_field(&result, "plaintext");
    assert_eq!(decrypted, plaintext);
    assert_eq!(
        js_sys::Reflect::get(&result, &JsValue::from_str("filename"))
            .unwrap()
            .as_string()
            .as_deref(),
        Some("roundtrip.bin")
    );
}

#[wasm_bindgen_test]
fn signed_container_verifies() {
    let (recipient_pk, recipient_sk) = keypair("ml-kem-768");
    let (signer_pk, signer_sk) = keypair("ml-dsa-65");

    let container = encrypt_container(
        b"signed payload",
        &recipient_pk,
        "",
        "",
        0,
        "ml-dsa-65",
        &signer_sk,
        &signer_pk,
    )
    .unwrap();

    let result = decrypt_container(&container, &recipient_sk).unwrap();
    let verified = js_sys::Reflect::get(&result, &JsValue::from_str("signatureVerified"))
        .unwrap()
        .as_bool()
        .unwrap();
    assert!(verified);
}

#[wasm_bindgen_test]
fn tampered_container_is_rejected() {
    let (public_key, private_key) = keypair("ml-kem-768");
    let mut container = encrypt_container(b"secret", &public_key, "", "", 0, "", &[], &[]).unwrap();
    let mid = container.len() / 2;
    container[mid] ^= 0x01;

    assert!(decrypt_container(&container, &private_key).is_err());
}

#[wasm_bindgen_test]
fn wrong_key_is_rejected() {
    let (public_key, _) = keypair("ml-kem-768");
    let (_, other_private_key) = keypair("ml-kem-768");
    let container = encrypt_container(b"secret", &public_key, "", "", 0, "", &[], &[]).unwrap();

    assert!(decrypt_container(&container, &other_private_key).is_err());
}

#[wasm_bindgen_test]
fn inspect_reports_header_fields() {
    let (public_key, _) = keypair("ml-kem-768");
    let container = encrypt_container(b"data", &public_key, "", "", 131072, "", &[], &[]).unwrap();

    let info = inspect_container(&container).unwrap();
    let chunk_size = js_sys::Reflect::get(&info, &JsValue::from_str("chunkSize"))
        .unwrap()
        .as_f64()
        .unwrap();
    assert_eq!(chunk_size, 131072.0);
}

#[wasm_bindgen_test]
fn sign_and_verify_message_roundtrip() {
    let (public_key, private_key) = keypair("ml-dsa-65");
    let message = b"message to sign";

    let signature = sign_message(message, &private_key, "ml-dsa-65").unwrap();
    assert!(verify_message(message, &signature, &public_key, "ml-dsa-65").unwrap());
    assert!(!verify_message(b"other", &signature, &public_key, "ml-dsa-65").unwrap());
}

#[wasm_bindgen_test]
fn slh_dsa_sign_and_verify() {
    let (public_key, private_key) = keypair("slh-dsa-sha2-128s");
    let message = b"slh-dsa message";

    let signature = sign_message(message, &private_key, "slh-dsa-sha2-128s").unwrap();
    assert!(verify_message(message, &signature, &public_key, "slh-dsa-sha2-128s").unwrap());
}

#[wasm_bindgen_test]
fn key_fingerprint_is_48_bytes() {
    let (public_key, _) = keypair("ml-kem-768");
    let fingerprint = key_fingerprint(&public_key).unwrap();
    assert_eq!(fingerprint.len(), 48);
}
