//! QVault benchmark harness.
//!
//! Measures wall-clock throughput of the core operations used by the SDKs:
//! container encryption/decryption (unsigned and ML-DSA-65 signed),
//! signature generation/verification, and KEM key generation. See
//! `docs/benchmarks.md` for methodology and how to reproduce results.
//!
//! Usage: `cargo run --release -p qvault-bench`

use qvault::{AsymmetricAlgorithm, EncryptParams, QVault, SignatureParams};
use std::hint::black_box;
use std::time::Instant;

const ITERS: usize = 5;

fn mib(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn time_it<F: FnMut() -> R, R>(mut f: F) -> (R, f64) {
    // Warmup.
    let _ = f();
    let start = Instant::now();
    let mut result = None;
    for _ in 0..ITERS {
        result = Some(f());
    }
    let elapsed = start.elapsed().as_secs_f64() / ITERS as f64;
    (result.unwrap(), elapsed)
}

fn bench_encrypt(qv: &QVault, plaintext: &[u8], recipient: &[u8], label: &str) {
    let params = EncryptParams::default();
    let (container, secs) = time_it(|| {
        qv.encrypt(
            black_box(plaintext),
            black_box(recipient),
            black_box(&params),
        )
        .unwrap()
    });
    let mib = mib(plaintext.len());
    println!(
        "{label:<38} {:>8.2} MiB/s  ({:.1} MiB in {:.2}s)",
        mib / secs,
        mib,
        secs
    );
    black_box(&container);
}

fn bench_decrypt(qv: &QVault, container: &[u8], private_key: &[u8], label: &str) {
    let (out, secs) = time_it(|| {
        qv.decrypt(black_box(container), black_box(private_key))
            .unwrap()
    });
    let mib = mib(out.plaintext.len());
    println!(
        "{label:<38} {:>8.2} MiB/s  ({:.1} MiB in {:.2}s)",
        mib / secs,
        mib,
        secs
    );
    black_box(&out);
}

fn main() {
    let qv = QVault::new();
    println!("provider: {}", qv.provider_name());
    println!("iterations per measurement: {ITERS}\n");

    // Key generation timings (single-shot; SLH-DSA is intentionally slow).
    for (alg, label) in [
        (AsymmetricAlgorithm::MlKem768, "keygen ml-kem-768"),
        (AsymmetricAlgorithm::MlDsa65, "keygen ml-dsa-65"),
        (
            AsymmetricAlgorithm::SlhDsaSha2_128s,
            "keygen slh-dsa-sha2-128s",
        ),
    ] {
        let start = Instant::now();
        let pair = qv.generate_keypair(alg).unwrap();
        let secs = start.elapsed().as_secs_f64();
        println!("{label:<38} {:>8.1} ms", secs * 1000.0);
        black_box(&pair);
    }
    println!();

    let kem = qv.generate_keypair(AsymmetricAlgorithm::MlKem768).unwrap();
    let ml_dsa = qv.generate_keypair(AsymmetricAlgorithm::MlDsa65).unwrap();

    for size_mib in [1usize, 16, 64] {
        let plaintext = vec![0xABu8; size_mib * 1024 * 1024];
        let container = qv
            .encrypt(&plaintext, &kem.public.der, &EncryptParams::default())
            .unwrap();
        let label = format!("encrypt {size_mib} MiB (unsigned)");
        bench_encrypt(&qv, &plaintext, &kem.public.der, &label);
        let label = format!("decrypt {size_mib} MiB (unsigned)");
        bench_decrypt(&qv, &container, kem.private.der(), &label);
        println!();
    }

    // Signed container benchmark (ML-DSA-65 envelope).
    let plaintext = vec![0xCDu8; 8 * 1024 * 1024];
    let params = EncryptParams {
        signer: Some(SignatureParams {
            algorithm: AsymmetricAlgorithm::MlDsa65,
            private_key: ml_dsa.private.der().to_vec(),
            public_key: ml_dsa.public.der.clone(),
        }),
        ..EncryptParams::default()
    };
    let container = qv.encrypt(&plaintext, &kem.public.der, &params).unwrap();
    bench_encrypt(
        &qv,
        &plaintext,
        &kem.public.der,
        "encrypt 8 MiB (ml-dsa-65 signed)",
    );
    bench_decrypt(
        &qv,
        &container,
        kem.private.der(),
        "decrypt 8 MiB (ml-dsa-65 signed)",
    );
    println!();

    // Raw signature benchmark.
    let message = vec![0x11u8; 1024];
    let (sig, secs) = time_it(|| {
        qv.sign(
            black_box(&message),
            black_box(ml_dsa.private.der()),
            AsymmetricAlgorithm::MlDsa65,
        )
        .unwrap()
    });
    println!(
        "{:<38} {:>8.1} ms  (1 KiB message)",
        "sign ml-dsa-65",
        secs * 1000.0
    );
    black_box(&sig);

    let (valid, secs) = time_it(|| {
        qv.verify(
            black_box(&message),
            black_box(&sig),
            black_box(&ml_dsa.public.der),
            AsymmetricAlgorithm::MlDsa65,
        )
        .unwrap()
    });
    println!(
        "{:<38} {:>8.1} ms  (1 KiB message, valid={valid})",
        "verify ml-dsa-65",
        secs * 1000.0
    );
}
