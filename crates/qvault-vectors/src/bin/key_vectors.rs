//! Generates `.qkey` protected-key test vectors per
//! `docs/qvault-key-format.md`.
//!
//! Writes `*.qkey` files plus a `manifest.json` (hex-encoded test keys
//! and the test passphrase — throwaway test data, NOT secrets) into the
//! directory given by `--out` (default: `interop/key-vectors`).
//!
//! Uses the OpenSSL provider backend, matching the CLI/key-store path.
//!
//! Usage: `cargo run -p qvault-vectors --bin key-vectors -- --out interop/key-vectors`

use qvault_core::algorithm::{Argon2idParams, AsymmetricAlgorithm};
use qvault_core::provider::CryptoProvider;
use qvault_keymanager::{protect_private_key, QKEY_HEADER_LEN};
use qvault_provider::OpenSslProvider;
use std::env;
use std::fs;
use std::path::PathBuf;

const TEST_PASSPHRASE: &[u8] = b"qvault-key-vector-passphrase";

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = env::args()
        .skip_while(|a| a != "--out")
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("interop/key-vectors"));
    fs::create_dir_all(out_dir.join("negative"))?;

    let provider = OpenSslProvider::new();
    let params = Argon2idParams::default();

    let cases: [(&str, AsymmetricAlgorithm); 3] = [
        ("ml-kem-768", AsymmetricAlgorithm::MlKem768),
        ("ml-dsa-65", AsymmetricAlgorithm::MlDsa65),
        ("slh-dsa-sha2-128s", AsymmetricAlgorithm::SlhDsaSha2_128s),
    ];

    let mut keys = serde_json::Map::new();
    let mut protected_blobs: Vec<(String, Vec<u8>)> = Vec::new();

    for (name, algorithm) in cases {
        let pair = provider.generate_key_pair(algorithm)?;
        let qkey = protect_private_key(&provider, &pair.private, TEST_PASSPHRASE, &params)?;
        let file_name = format!("{name}.qkey");
        fs::write(out_dir.join(&file_name), &qkey)?;
        protected_blobs.push((name.to_owned(), qkey));
        keys.insert(
            name.to_owned(),
            serde_json::json!({
                "file": file_name,
                "algorithm": format!("{algorithm:?}").to_lowercase(),
                "public_key_hex": hex(&pair.public.der),
                "private_key_hex": hex(pair.private.der()),
            }),
        );
        println!(
            "wrote {file_name} ({} bytes)",
            protected_blobs.last().unwrap().1.len()
        );
    }

    // ---- Negative vectors ----

    let mut negatives = serde_json::Map::new();
    let mut write_neg = |name: &str,
                         bytes: &[u8],
                         base: &str,
                         note: &str|
     -> Result<(), Box<dyn std::error::Error>> {
        let file_name = format!("negative/{name}.qkey");
        fs::write(out_dir.join(&file_name), bytes)?;
        negatives.insert(
            name.to_owned(),
            serde_json::json!({
                "file": file_name,
                "base": base,
                "expect": "unprotect_error",
                "note": note,
            }),
        );
        Ok(())
    };

    let (ml_kem_name, ml_kem_blob) = &protected_blobs[0];

    // Flip a byte inside the ciphertext region (past the 60-byte header).
    let mut v = ml_kem_blob.clone();
    let mid = v.len() / 2;
    v[mid] ^= 0x01;
    write_neg(
        "bitflip",
        &v,
        &format!("{ml_kem_name}.qkey"),
        "single bit flipped inside wrapped ciphertext",
    )?;

    // Truncate the file.
    write_neg(
        "truncate",
        &ml_kem_blob[..ml_kem_blob.len() / 2],
        &format!("{ml_kem_name}.qkey"),
        "file truncated mid-ciphertext",
    )?;

    // Corrupt the magic.
    let mut v = ml_kem_blob.clone();
    v[0] = b'X';
    write_neg(
        "bad-magic",
        &v,
        &format!("{ml_kem_name}.qkey"),
        "QVPK magic replaced",
    )?;

    // Trailing garbage after a valid blob.
    let mut v = ml_kem_blob.clone();
    v.extend_from_slice(b"TRAILING-GARBAGE");
    write_neg(
        "trailing-garbage",
        &v,
        &format!("{ml_kem_name}.qkey"),
        "bytes appended after tag",
    )?;

    // Empty input.
    write_neg(
        "empty",
        &[],
        &format!("{ml_kem_name}.qkey"),
        "zero-length file",
    )?;

    // Wrong passphrase is expressed in the manifest (no file needed).
    negatives.insert(
        "wrong-passphrase".to_owned(),
        serde_json::json!({
            "file": format!("{ml_kem_name}.qkey"),
            "passphrase": "definitely-the-wrong-passphrase",
            "expect": "unprotect_error",
            "note": "valid .qkey opened with an incorrect passphrase",
        }),
    );

    let manifest = serde_json::json!({
        "format": "qvault-key-vectors/1",
        "spec": "docs/qvault-key-format.md",
        "provider": provider.name(),
        "argon2id_params": {
            "iterations": params.iterations,
            "memory_kib": params.memory_kib,
            "parallelism": params.parallelism,
        },
        "passphrase": "qvault-key-vector-passphrase",
        "header_len": QKEY_HEADER_LEN,
        "keys": keys,
        "negative": negatives,
        "note": "All key material and the passphrase are throwaway test data; they protect nothing and must never be used for real keys.",
    });

    let manifest_path = out_dir.join("manifest.json");
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
    println!("wrote key vectors to {}", out_dir.display());
    Ok(())
}
