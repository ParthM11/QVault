//! PyO3 bindings for the QVault SDK.
//!
//! Exposes the same operations as the Rust `qvault` facade and the
//! `qvault-wasm` JavaScript API so all SDKs share identical behavior and
//! key encodings (pure-Rust provider backend).

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyModule};
use qvault::{AsymmetricAlgorithm, EncryptParams, QVault, SignatureParams};

fn sdk_err(error: qvault::Error) -> PyErr {
    PyValueError::new_err(error.to_string())
}

fn parse_algorithm(name: &str) -> PyResult<AsymmetricAlgorithm> {
    match name {
        "ml-kem-768" | "ML-KEM-768" => Ok(AsymmetricAlgorithm::MlKem768),
        "ml-dsa-65" | "ML-DSA-65" => Ok(AsymmetricAlgorithm::MlDsa65),
        "slh-dsa-sha2-128s" | "SLH-DSA-SHA2-128s" => Ok(AsymmetricAlgorithm::SlhDsaSha2_128s),
        other => Err(PyValueError::new_err(format!(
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

/// Returns the name of the active cryptographic provider.
#[pyfunction]
fn provider_name() -> &'static str {
    QVault::new().provider_name()
}

/// Generates an asymmetric key pair.
///
/// `algorithm` is one of `"ml-kem-768"`, `"ml-dsa-65"`, or
/// `"slh-dsa-sha2-128s"`. Returns a dict with `algorithm`, `public_key`,
/// and `private_key` (both `bytes` of raw provider-encoded key material).
/// The private key bytes exist only in this call's return value; callers
/// MUST keep them client-side and SHOULD protect them before persisting.
#[pyfunction]
fn generate_keypair(py: Python<'_>, algorithm: &str) -> PyResult<Py<PyDict>> {
    let algorithm = parse_algorithm(algorithm)?;
    let pair = QVault::new().generate_keypair(algorithm).map_err(sdk_err)?;

    let dict = PyDict::new(py);
    dict.set_item("algorithm", algorithm_name(algorithm))?;
    dict.set_item("public_key", PyBytes::new(py, &pair.public.der))?;
    dict.set_item("private_key", PyBytes::new(py, pair.private.der()))?;
    Ok(dict.unbind())
}

/// Encrypts `plaintext` into a `.qvault` container.
///
/// `recipient_public_key` is the raw ML-KEM-768 encapsulation key bytes.
/// `sign_algorithm` may be `None` for no signature, or `"ml-dsa-65"` /
/// `"slh-dsa-sha2-128s"` with `sign_private_key`/`sign_public_key` set.
/// `chunk_size` of `None` selects the format default.
///
/// Returns the complete `.qvault` container as `bytes`.
#[pyfunction]
#[pyo3(signature = (
    plaintext,
    recipient_public_key,
    *,
    filename=None,
    comment=None,
    chunk_size=None,
    sign_algorithm=None,
    sign_private_key=None,
    sign_public_key=None
))]
fn encrypt(
    py: Python<'_>,
    plaintext: &[u8],
    recipient_public_key: &[u8],
    filename: Option<&str>,
    comment: Option<&str>,
    chunk_size: Option<u32>,
    sign_algorithm: Option<&str>,
    sign_private_key: Option<&[u8]>,
    sign_public_key: Option<&[u8]>,
) -> PyResult<Py<PyBytes>> {
    let signer = match (sign_algorithm, sign_private_key, sign_public_key) {
        (None, None, None) => None,
        (Some(alg), Some(private_key), Some(public_key)) => {
            let algorithm = parse_algorithm(alg)?;
            if !algorithm.is_signature() {
                return Err(PyValueError::new_err(
                    "signing algorithm must be a signature algorithm",
                ));
            }
            Some(SignatureParams {
                algorithm,
                private_key: private_key.to_vec(),
                public_key: public_key.to_vec(),
            })
        }
        _ => {
            return Err(PyValueError::new_err(
                "sign_algorithm, sign_private_key, and sign_public_key must be provided together",
            ));
        }
    };

    let params = EncryptParams {
        chunk_size,
        filename: filename.map(str::to_owned),
        comment: comment.map(str::to_owned),
        signer,
    };

    let container = QVault::new()
        .encrypt(plaintext, recipient_public_key, &params)
        .map_err(sdk_err)?;
    Ok(PyBytes::new(py, &container).unbind())
}

/// Decrypts and verifies a `.qvault` container.
///
/// `private_key` is the raw ML-KEM-768 decapsulation-key bytes. Returns a
/// dict with `plaintext` (bytes), `signature_verified` (bool), and
/// optional `filename`/`comment` strings. Raises on any authentication or
/// signature failure — plaintext is never returned for invalid containers.
#[pyfunction]
fn decrypt(py: Python<'_>, container: &[u8], private_key: &[u8]) -> PyResult<Py<PyDict>> {
    let output = QVault::new()
        .decrypt(container, private_key)
        .map_err(sdk_err)?;

    let dict = PyDict::new(py);
    dict.set_item("plaintext", PyBytes::new(py, &output.plaintext))?;
    dict.set_item("signature_verified", output.signature_verified)?;
    if let Some(filename) = output.filename {
        dict.set_item("filename", filename)?;
    }
    if let Some(comment) = output.comment {
        dict.set_item("comment", comment)?;
    }
    Ok(dict.unbind())
}

/// Inspects a `.qvault` container header without decrypting it.
///
/// Returns a dict with `format_version`, `signature_algorithm`
/// (`None` when unsigned), `chunk_size`, and `recipient_fingerprint`
/// (48-byte `bytes`).
#[pyfunction]
fn inspect(py: Python<'_>, container: &[u8]) -> PyResult<Py<PyDict>> {
    let info = QVault::new().inspect(container).map_err(sdk_err)?;

    let dict = PyDict::new(py);
    dict.set_item("format_version", i64::from(info.format_version))?;
    dict.set_item(
        "signature_algorithm",
        info.signature_algorithm.map(algorithm_name),
    )?;
    dict.set_item("chunk_size", i64::from(info.chunk_size))?;
    dict.set_item(
        "recipient_fingerprint",
        PyBytes::new(py, &info.recipient_fingerprint),
    )?;
    Ok(dict.unbind())
}

/// Computes the SHA-384 fingerprint of an encoded public key.
///
/// Returns the 48-byte fingerprint as `bytes`.
#[pyfunction]
fn key_fingerprint(py: Python<'_>, public_key: &[u8]) -> PyResult<Py<PyBytes>> {
    let fingerprint = QVault::new().key_fingerprint(public_key).map_err(sdk_err)?;
    Ok(PyBytes::new(py, &fingerprint).unbind())
}

/// Signs `message` with a signature private key.
///
/// `algorithm` is `"ml-dsa-65"` or `"slh-dsa-sha2-128s"`. Returns the raw
/// signature bytes.
#[pyfunction]
fn sign(
    py: Python<'_>,
    message: &[u8],
    private_key: &[u8],
    algorithm: &str,
) -> PyResult<Py<PyBytes>> {
    let algorithm = parse_algorithm(algorithm)?;
    let signature = QVault::new()
        .sign(message, private_key, algorithm)
        .map_err(sdk_err)?;
    Ok(PyBytes::new(py, &signature).unbind())
}

/// Verifies a signature over `message`.
///
/// `algorithm` is `"ml-dsa-65"` or `"slh-dsa-sha2-128s"`. Returns `True`
/// only if the signature is valid for the given public key and message.
#[pyfunction]
fn verify(message: &[u8], signature: &[u8], public_key: &[u8], algorithm: &str) -> PyResult<bool> {
    let algorithm = parse_algorithm(algorithm)?;
    QVault::new()
        .verify(message, signature, public_key, algorithm)
        .map_err(sdk_err)
}

/// QVault Python SDK native module.
#[pymodule]
fn _qvault(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(provider_name, module)?)?;
    module.add_function(wrap_pyfunction!(generate_keypair, module)?)?;
    module.add_function(wrap_pyfunction!(encrypt, module)?)?;
    module.add_function(wrap_pyfunction!(decrypt, module)?)?;
    module.add_function(wrap_pyfunction!(inspect, module)?)?;
    module.add_function(wrap_pyfunction!(key_fingerprint, module)?)?;
    module.add_function(wrap_pyfunction!(sign, module)?)?;
    module.add_function(wrap_pyfunction!(verify, module)?)?;
    Ok(())
}
