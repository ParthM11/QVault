//! Fuzz target: full `.qvault` container decryption path.
//!
//! Uses a fixed ML-KEM-768 decapsulation key (any 64-byte seed is valid key
//! material for ML-KEM) and feeds arbitrary bytes through the complete
//! parser: header → metadata → chunk records → manifest → signature
//! envelope. Every rejection path must return `Err`, never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qvault_container::decrypt;
use qvault_core::key::PrivateKey;
use qvault_core::provider::CryptoProvider;
use qvault_provider::PureRustProvider;

fuzz_target!(|data: &[u8]| {
    // Deterministic, valid-format private key (64-byte ML-KEM seed).
    let private_key = PrivateKey::new(
        qvault_core::algorithm::AsymmetricAlgorithm::MlKem768,
        vec![0x42u8; 64],
    );
    let provider = PureRustProvider::new();
    let mut output = Vec::new();
    let _ = decrypt(&provider, &private_key, data, &mut output);
    // `output` contents are meaningless on failure and must never be
    // treated as plaintext.
});
