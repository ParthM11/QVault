//! End-to-end tests exercising the real OpenSSL provider through the CLI
//! argument path: keygen -> encrypt -> decrypt -> verify, plus negative
//! cases. These run in CI where a full C toolchain is available.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use qvault_cli::run_with_args;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn tempdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "qvault-e2e-{tag}-{}-{nanos}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the compiled `qvault` binary with an isolated home and passphrase.
fn run_binary(dir: &Path, passphrase: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_qvault"))
        .args(args)
        .env("QVVAULT_HOME", dir.join("home"))
        .env("QVVAULT_PASSPHRASE", passphrase)
        .output()
        .expect("spawn qvault")
}

fn s(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn run(args: &[String]) -> Result<(), qvault_cli::CliError> {
    let mut argv = vec!["qvault".to_owned()];
    argv.extend_from_slice(args);
    run_with_args(argv)
}

fn keygen(dir: &Path, algorithm: &str, name: &str) -> (PathBuf, PathBuf) {
    let public = dir.join(format!("{name}.pub"));
    let private = dir.join(format!("{name}.key"));
    run(&[
        "keygen".into(),
        "--algorithm".into(),
        algorithm.into(),
        "--public-out".into(),
        s(&public),
        "--private-out".into(),
        s(&private),
    ])
    .expect("keygen");
    (public, private)
}

#[test]
fn encrypt_decrypt_roundtrip_multi_chunk() {
    let dir = tempdir("roundtrip");
    let (public, private) = keygen(&dir, "ml-kem-768", "kem");

    let input = dir.join("input.bin");
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    fs::write(&input, &data).unwrap();

    let output = dir.join("output.qvault");
    run(&[
        "encrypt".into(),
        s(&input),
        "--recipient-key".into(),
        s(&public),
        "--output".into(),
        s(&output),
        "--chunk-size".into(),
        "65536".into(),
        "--comment".into(),
        "e2e test".into(),
    ])
    .expect("encrypt");
    assert!(output.exists());

    // Header inspection works without the private key.
    run(&["info".into(), s(&output)]).expect("info");

    let decrypted = dir.join("decrypted.bin");
    run(&[
        "decrypt".into(),
        s(&output),
        "--private-key".into(),
        s(&private),
        "--output".into(),
        s(&decrypted),
    ])
    .expect("decrypt");
    assert_eq!(fs::read(&decrypted).unwrap(), data);
}

#[test]
fn signed_container_verifies() {
    let dir = tempdir("signed");
    let (kem_public, kem_private) = keygen(&dir, "ml-kem-768", "kem");
    let (sig_public, sig_private) = keygen(&dir, "ml-dsa-65", "sign");

    let input = dir.join("message.txt");
    fs::write(&input, b"attested payload").unwrap();
    let output = dir.join("signed.qvault");
    run(&[
        "encrypt".into(),
        s(&input),
        "--recipient-key".into(),
        s(&kem_public),
        "--output".into(),
        s(&output),
        "--sign-private-key".into(),
        s(&sig_private),
        "--sign-public-key".into(),
        s(&sig_public),
        "--sign-algorithm".into(),
        "ml-dsa-65".into(),
    ])
    .expect("encrypt");

    let decrypted = dir.join("out.txt");
    run(&[
        "decrypt".into(),
        s(&output),
        "--private-key".into(),
        s(&kem_private),
        "--output".into(),
        s(&decrypted),
    ])
    .expect("decrypt");
    assert_eq!(fs::read(&decrypted).unwrap(), b"attested payload");
}

#[test]
fn slh_dsa_signature_verifies() {
    let dir = tempdir("slh");
    let (kem_public, kem_private) = keygen(&dir, "ml-kem-768", "kem");
    let (sig_public, sig_private) = keygen(&dir, "slh-dsa-sha2-128s", "sign");

    let input = dir.join("data.bin");
    fs::write(&input, b"slh signed").unwrap();
    let output = dir.join("slh.qvault");
    run(&[
        "encrypt".into(),
        s(&input),
        "--recipient-key".into(),
        s(&kem_public),
        "--output".into(),
        s(&output),
        "--sign-private-key".into(),
        s(&sig_private),
        "--sign-public-key".into(),
        s(&sig_public),
        "--sign-algorithm".into(),
        "slh-dsa-sha2-128s".into(),
    ])
    .expect("encrypt");

    let decrypted = dir.join("out.bin");
    run(&[
        "decrypt".into(),
        s(&output),
        "--private-key".into(),
        s(&kem_private),
        "--output".into(),
        s(&decrypted),
    ])
    .expect("decrypt");
    assert_eq!(fs::read(&decrypted).unwrap(), b"slh signed");
}

#[test]
fn tampered_container_is_rejected() {
    let dir = tempdir("tamper");
    let (public, private) = keygen(&dir, "ml-kem-768", "kem");

    let input = dir.join("input.bin");
    fs::write(&input, vec![0xABu8; 90_000]).unwrap();
    let output = dir.join("file.qvault");
    run(&[
        "encrypt".into(),
        s(&input),
        "--recipient-key".into(),
        s(&public),
        "--output".into(),
        s(&output),
    ])
    .expect("encrypt");

    // Flip a byte well inside the chunk region.
    let mut bytes = fs::read(&output).unwrap();
    let offset = bytes.len() / 2;
    bytes[offset] ^= 0x01;
    fs::write(&output, &bytes).unwrap();

    let decrypted = dir.join("out.bin");
    let result = run(&[
        "decrypt".into(),
        s(&output),
        "--private-key".into(),
        s(&private),
        "--output".into(),
        s(&decrypted),
    ]);
    assert!(result.is_err());
    // The temporary plaintext file must not survive a failed decrypt.
    assert!(!decrypted.exists());
    assert!(!dir.join("out.bin.part").exists());
}

#[test]
fn wrong_key_is_rejected() {
    let dir = tempdir("wrongkey");
    let (public, _private) = keygen(&dir, "ml-kem-768", "kem-a");
    let (_other_public, other_private) = keygen(&dir, "ml-kem-768", "kem-b");

    let input = dir.join("input.bin");
    fs::write(&input, b"secret").unwrap();
    let output = dir.join("file.qvault");
    run(&[
        "encrypt".into(),
        s(&input),
        "--recipient-key".into(),
        s(&public),
        "--output".into(),
        s(&output),
    ])
    .expect("encrypt");

    let decrypted = dir.join("out.bin");
    let result = run(&[
        "decrypt".into(),
        s(&output),
        "--private-key".into(),
        s(&other_private),
        "--output".into(),
        s(&decrypted),
    ]);
    assert!(result.is_err());
    assert!(!decrypted.exists());
}

#[test]
fn empty_file_roundtrip() {
    let dir = tempdir("empty");
    let (public, private) = keygen(&dir, "ml-kem-768", "kem");

    let input = dir.join("empty.bin");
    fs::write(&input, b"").unwrap();
    let output = dir.join("empty.qvault");
    run(&[
        "encrypt".into(),
        s(&input),
        "--recipient-key".into(),
        s(&public),
        "--output".into(),
        s(&output),
    ])
    .expect("encrypt");

    let decrypted = dir.join("out.bin");
    run(&[
        "decrypt".into(),
        s(&output),
        "--private-key".into(),
        s(&private),
        "--output".into(),
        s(&decrypted),
    ])
    .expect("decrypt");
    assert_eq!(fs::read(&decrypted).unwrap(), b"");
}

#[test]
fn store_keygen_encrypt_decrypt_by_name() {
    let dir = tempdir("store");
    let pw = "store-test-passphrase";

    // Generate a protected key pair in the store.
    let out = run_binary(
        &dir,
        pw,
        &["keygen", "--algorithm", "ml-kem-768", "--name", "alice"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The store lists the entry.
    let out = run_binary(&dir, pw, &["keys"]);
    assert!(out.status.success());
    let listing = String::from_utf8_lossy(&out.stdout);
    assert!(listing.contains("alice"), "listing: {listing}");

    // Encrypt to the store name, decrypt with the store name.
    let input = dir.join("doc.bin");
    let data = vec![0x5Au8; 150_000];
    fs::write(&input, &data).unwrap();
    let output = dir.join("doc.qvault");
    let out = run_binary(
        &dir,
        pw,
        &[
            "encrypt",
            &s(&input),
            "--recipient-key",
            "alice",
            "--output",
            &s(&output),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let decrypted = dir.join("doc.out");
    let out = run_binary(
        &dir,
        pw,
        &[
            "decrypt",
            &s(&output),
            "--private-key",
            "alice",
            "--output",
            &s(&decrypted),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&decrypted).unwrap(), data);
}

#[test]
fn store_wrong_passphrase_is_rejected() {
    let dir = tempdir("storebadpw");
    let out = run_binary(
        &dir,
        "right-passphrase",
        &["keygen", "--algorithm", "ml-kem-768", "--name", "bob"],
    );
    assert!(out.status.success());

    let input = dir.join("f.bin");
    fs::write(&input, b"data").unwrap();
    let output = dir.join("f.qvault");
    let out = run_binary(
        &dir,
        "right-passphrase",
        &[
            "encrypt",
            &s(&input),
            "--recipient-key",
            "bob",
            "--output",
            &s(&output),
        ],
    );
    assert!(out.status.success());

    let decrypted = dir.join("f.out");
    let out = run_binary(
        &dir,
        "wrong-passphrase",
        &[
            "decrypt",
            &s(&output),
            "--private-key",
            "bob",
            "--output",
            &s(&decrypted),
        ],
    );
    assert!(!out.status.success());
    assert!(!decrypted.exists());
}

#[test]
fn store_signing_key_signs_and_verifies() {
    let dir = tempdir("storesign");
    let pw = "signing-passphrase";

    for (alg, name) in [("ml-kem-768", "kem"), ("ml-dsa-65", "signer")] {
        let out = run_binary(&dir, pw, &["keygen", "--algorithm", alg, "--name", name]);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let input = dir.join("msg.txt");
    fs::write(&input, b"store-signed message").unwrap();
    let output = dir.join("signed.qvault");
    let out = run_binary(
        &dir,
        pw,
        &[
            "encrypt",
            &s(&input),
            "--recipient-key",
            "kem",
            "--output",
            &s(&output),
            "--sign-private-key",
            "signer",
            "--sign-public-key",
            "signer",
            "--sign-algorithm",
            "ml-dsa-65",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let decrypted = dir.join("msg.out");
    let out = run_binary(
        &dir,
        pw,
        &[
            "decrypt",
            &s(&output),
            "--private-key",
            "kem",
            "--output",
            &s(&decrypted),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&decrypted).unwrap(), b"store-signed message");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("signature: verified"), "stdout: {stdout}");
}

#[test]
fn help_and_version_exit_successfully() {
    // clap models --help/--version as pseudo-errors; they must surface as
    // success, not as usage failures (regression test for the exit-code bug).
    assert!(run_with_args(["qvault", "--help"]).is_ok());
    assert!(run_with_args(["qvault", "--version"]).is_ok());
    // A genuine parse error must still fail.
    assert!(run_with_args(["qvault", "--definitely-not-a-flag"]).is_err());
}
