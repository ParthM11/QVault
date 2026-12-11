//! Generates golden `.qvault` format test vectors and negative vectors
//! per `docs/qvault-format.md` §16.
//!
//! Writes binary `.qvault` files plus a `manifest.json` (hex-encoded test
//! keys — these are throwaway test keys, NOT secrets) into the directory
//! given by `--out` (default: `interop/format-vectors`).
//!
//! Key material and container bytes are random per run; the generated
//! files are recorded vectors committed to the repository.
//!
//! Usage: `cargo run -p qvault-vectors --bin format-vectors -- --out interop/format-vectors`

use qvault::{AsymmetricAlgorithm, EncryptParams, QVault, SignatureParams};
use std::env;
use std::fs;
use std::path::PathBuf;

const HEADER_LEN: usize = 1194;
/// `envelope_length u32 | sig_alg u16 | fingerprint 48 | key_len u32`
const ENVELOPE_FIXED_LEN: usize = 58;

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Deterministic plaintext pattern.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Offset of the first chunk record: header + metadata block
/// (`ct_len u32 | nonce 12 | ct | tag 16`).
fn chunks_start(container: &[u8]) -> usize {
    let meta_ct_len = u32::from_be_bytes([
        container[HEADER_LEN],
        container[HEADER_LEN + 1],
        container[HEADER_LEN + 2],
        container[HEADER_LEN + 3],
    ]) as usize;
    HEADER_LEN + 4 + 12 + meta_ct_len + 16
}

/// Offset of the signature envelope: it follows the manifest block,
/// which follows the chunk records. `chunk_region_len` is the total
/// byte length of all chunk records (`pt_len + 16` tag each).
fn envelope_offset(container: &[u8], chunk_region_len: usize) -> usize {
    let cs = chunks_start(container);
    let manifest_start = cs + chunk_region_len;
    let manifest_ct_len = u32::from_be_bytes([
        container[manifest_start],
        container[manifest_start + 1],
        container[manifest_start + 2],
        container[manifest_start + 3],
    ]) as usize;
    manifest_start + 4 + 12 + manifest_ct_len + 16
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = env::args()
        .skip_while(|a| a != "--out")
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("interop/format-vectors"));
    fs::create_dir_all(out_dir.join("negative"))?;

    let qv = QVault::new();

    let recipient = qv.generate_keypair(AsymmetricAlgorithm::MlKem768)?;
    let wrong_recipient = qv.generate_keypair(AsymmetricAlgorithm::MlKem768)?;
    let ml_dsa = qv.generate_keypair(AsymmetricAlgorithm::MlDsa65)?;
    let wrong_ml_dsa = qv.generate_keypair(AsymmetricAlgorithm::MlDsa65)?;
    let slh_dsa = qv.generate_keypair(AsymmetricAlgorithm::SlhDsaSha2_128s)?;

    let sha = |data: &[u8]| qv.key_fingerprint(data).map(|d| hex(&d));

    let mut files = serde_json::Map::new();
    let mut plaintexts = serde_json::Map::new();

    // Golden vectors: (name, plaintext, chunk_size, filename, comment, signer)
    type Case = (
        &'static str,
        Vec<u8>,
        Option<u32>,
        Option<&'static str>,
        Option<&'static str>,
        Option<AsymmetricAlgorithm>,
    );
    let cases: Vec<Case> = vec![
        ("empty", vec![], None, None, None, None),
        ("single", pattern(100), None, None, None, None),
        ("multi", pattern(200_000), Some(65_536), None, None, None),
        (
            "meta",
            pattern(1024),
            None,
            Some("report.pdf"),
            Some("QVault format vector"),
            None,
        ),
        (
            "signed-mldsa",
            pattern(8192),
            None,
            Some("signed.bin"),
            None,
            Some(AsymmetricAlgorithm::MlDsa65),
        ),
        (
            "signed-slh",
            pattern(8192),
            None,
            Some("signed-slh.bin"),
            None,
            Some(AsymmetricAlgorithm::SlhDsaSha2_128s),
        ),
    ];

    let mut containers = serde_json::Map::new();
    for (name, plaintext, chunk_size, filename, comment, signer_alg) in cases {
        let signer = signer_alg.map(|alg| {
            let pair = if alg == AsymmetricAlgorithm::MlDsa65 {
                &ml_dsa
            } else {
                &slh_dsa
            };
            SignatureParams {
                algorithm: alg,
                private_key: pair.private.der().to_vec(),
                public_key: pair.public.der.clone(),
            }
        });
        let container = qv.encrypt(
            &plaintext,
            &recipient.public.der,
            &EncryptParams {
                chunk_size,
                filename: filename.map(str::to_owned),
                comment: comment.map(str::to_owned),
                signer,
            },
        )?;
        let file_name = format!("{name}.qvault");
        fs::write(out_dir.join(&file_name), &container)?;
        plaintexts.insert(
            name.to_owned(),
            serde_json::json!({
                "sha384_hex": sha(&plaintext)?,
                "len": plaintext.len(),
                "filename": filename,
                "comment": comment,
                "signature_algorithm": signer_alg.map(|a| match a {
                    AsymmetricAlgorithm::MlDsa65 => "ml-dsa-65",
                    AsymmetricAlgorithm::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
                    _ => "unknown",
                }),
            }),
        );
        containers.insert(
            name.to_owned(),
            serde_json::json!({
                "file": file_name,
                "size": container.len(),
            }),
        );
        files.insert(name.to_owned(), serde_json::json!(file_name));
    }

    // ---- Negative vectors ----

    let multi = fs::read(out_dir.join("multi.qvault"))?;
    let signed_mldsa = fs::read(out_dir.join("signed-mldsa.qvault"))?;
    let chunk0_start = chunks_start(&multi);
    // Chunk records are raw `ciphertext || tag(16)` with no per-record
    // header (spec §7). multi: 200_000 bytes at 65_536 chunk size => 4
    // chunks; first three are full records of 65_552 bytes, the last is
    // 3_392 + 16 = 3_408 bytes, then the manifest block.
    const FULL_CHUNK_RECORD: usize = 65_552;
    const LAST_CHUNK_RECORD: usize = 3_408;
    let manifest_start = chunk0_start + 3 * FULL_CHUNK_RECORD + LAST_CHUNK_RECORD;
    let manifest_ct_len = u32::from_be_bytes([
        multi[manifest_start],
        multi[manifest_start + 1],
        multi[manifest_start + 2],
        multi[manifest_start + 3],
    ]) as usize;
    let manifest_block_len = 4 + 12 + manifest_ct_len + 16;
    assert_eq!(
        manifest_start + manifest_block_len,
        multi.len(),
        "multi.qvault geometry self-check failed"
    );

    let mut negatives = serde_json::Map::new();
    let mut write_neg = |name: &str,
                         bytes: &[u8],
                         base: &str,
                         note: &str|
     -> Result<(), Box<dyn std::error::Error>> {
        let file_name = format!("negative/{name}.qvault");
        fs::write(out_dir.join(&file_name), bytes)?;
        negatives.insert(
            name.to_owned(),
            serde_json::json!({
                "file": file_name,
                "base": base,
                "expect": "decrypt_error",
                "note": note,
            }),
        );
        Ok(())
    };

    // Bit-flip inside the first chunk's ciphertext (record = ct || tag).
    let mut v = multi.clone();
    v[chunk0_start + 100] ^= 0x01;
    write_neg(
        "bitflip-chunk",
        &v,
        "multi.qvault",
        "single bit flipped in chunk ciphertext",
    )?;

    // Swap the first two (equal-length) chunk records.
    let mut v = multi.clone();
    let (a, b) = (chunk0_start, chunk0_start + FULL_CHUNK_RECORD);
    let mut tmp = vec![0u8; FULL_CHUNK_RECORD];
    tmp.copy_from_slice(&v[a..a + FULL_CHUNK_RECORD]);
    v.copy_within(b..b + FULL_CHUNK_RECORD, a);
    v[b..b + FULL_CHUNK_RECORD].copy_from_slice(&tmp);
    write_neg(
        "swap-chunks",
        &v,
        "multi.qvault",
        "first two chunk records exchanged",
    )?;

    // Truncate at 60%.
    let cut = multi.len() * 6 / 10;
    write_neg(
        "truncate",
        &multi[..cut],
        "multi.qvault",
        "file truncated mid-stream",
    )?;

    // Duplicate the first chunk record in place.
    let mut v = Vec::with_capacity(multi.len() + FULL_CHUNK_RECORD);
    v.extend_from_slice(&multi[..chunk0_start + FULL_CHUNK_RECORD]);
    v.extend_from_slice(&multi[chunk0_start..chunk0_start + FULL_CHUNK_RECORD]);
    v.extend_from_slice(&multi[chunk0_start + FULL_CHUNK_RECORD..]);
    write_neg(
        "duplicate-chunk",
        &v,
        "multi.qvault",
        "first chunk record duplicated",
    )?;

    // Modify the KEM algorithm ID in the header (offset 10, u16).
    let mut v = multi.clone();
    v[10] = 0x77;
    v[11] = 0x77;
    write_neg(
        "header-alg-id",
        &v,
        "multi.qvault",
        "unknown kem_alg 0x7777 in header",
    )?;

    // Append trailing garbage.
    let mut v = multi.clone();
    v.extend_from_slice(b"GARBAGE-GARBAGE");
    write_neg(
        "trailing-garbage",
        &v,
        "multi.qvault",
        "bytes appended after manifest",
    )?;

    // Tamper inside the signature envelope of the ML-DSA signed file.
    // signed-mldsa: 8_192 plaintext bytes, default 1 MiB chunk => one
    // chunk record of 8_192 + 16 = 8_208 bytes.
    let env_start = envelope_offset(&signed_mldsa, 8_208);
    let envelope_len = u32::from_be_bytes([
        signed_mldsa[env_start],
        signed_mldsa[env_start + 1],
        signed_mldsa[env_start + 2],
        signed_mldsa[env_start + 3],
    ]) as usize;
    assert_eq!(
        env_start + envelope_len,
        signed_mldsa.len(),
        "envelope must be the container tail"
    );
    // Envelope: len(4) | sig_alg(2) | fingerprint(48) | key_len(4) |
    // signer_pubkey | signature.
    let key_len = u32::from_be_bytes([
        signed_mldsa[env_start + 54],
        signed_mldsa[env_start + 55],
        signed_mldsa[env_start + 56],
        signed_mldsa[env_start + 57],
    ]) as usize;
    assert_eq!(key_len, wrong_ml_dsa.public.der.len());
    let sig_start = env_start + ENVELOPE_FIXED_LEN + key_len;
    let mut v = signed_mldsa.clone();
    v[sig_start + 100] ^= 0x40;
    write_neg(
        "sig-tamper",
        &v,
        "signed-mldsa.qvault",
        "byte flipped inside signature",
    )?;

    // Replace the embedded signer public key with a different valid
    // ML-DSA-65 key (same length) — signature must not verify.
    let mut v = signed_mldsa.clone();
    let key_start = env_start + ENVELOPE_FIXED_LEN;
    v[key_start..key_start + key_len].copy_from_slice(&wrong_ml_dsa.public.der);
    write_neg(
        "wrong-sig-key",
        &v,
        "signed-mldsa.qvault",
        "signer public key swapped for an unrelated ML-DSA-65 key",
    )?;

    // Wrong recipient key is expressed in the manifest (no file needed).
    negatives.insert(
        "wrong-recipient-key".to_owned(),
        serde_json::json!({
            "file": "multi.qvault",
            "use_key": "wrong_recipient_private_hex",
            "expect": "decrypt_error",
            "note": "container decrypted with an unrelated ML-KEM private key",
        }),
    );

    let manifest = serde_json::json!({
        "format": "qvault-format-vectors/1",
        "spec": "docs/qvault-format.md section 16",
        "provider": qv.provider_name(),
        "keys": {
            "recipient_private_hex": hex(recipient.private.der()),
            "wrong_recipient_private_hex": hex(wrong_recipient.private.der()),
            "ml_dsa_65_signer": {
                "public_hex": hex(&ml_dsa.public.der),
                "private_hex": hex(ml_dsa.private.der()),
            },
            "slh_dsa_sha2_128s_signer": {
                "public_hex": hex(&slh_dsa.public.der),
                "private_hex": hex(slh_dsa.private.der()),
            },
            "wrong_ml_dsa_65_public_hex": hex(&wrong_ml_dsa.public.der),
        },
        "files": files,
        "plaintexts": plaintexts,
        "containers": containers,
        "negative": negatives,
        "note": "All key material is throwaway test data generated for vectors; it protects nothing and must never be used for real data.",
    });

    let manifest_path = out_dir.join("manifest.json");
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
    println!("wrote format vectors to {}", out_dir.display());
    Ok(())
}
