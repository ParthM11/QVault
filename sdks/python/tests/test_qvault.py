"""Tests for the qvault Python SDK, including cross-language interop vectors."""

import hashlib
import json
import os
from pathlib import Path

import pytest

import qvault

REPO_ROOT = Path(__file__).resolve().parents[3]
VECTORS_DIR = Path(os.environ.get("QVAULT_VECTORS_DIR", REPO_ROOT / "interop" / "vectors"))
VECTORS_PATH = VECTORS_DIR / "vectors.json"

requires_vectors = pytest.mark.skipif(
    not VECTORS_PATH.exists(),
    reason="interop vectors not generated (run: cargo run -p qvault-vectors -- --out interop/vectors)",
)


def unhex(value: str) -> bytes:
    return bytes.fromhex(value)


@pytest.fixture(scope="module")
def vectors():
    with open(VECTORS_PATH) as f:
        return json.load(f)


def test_provider_name():
    assert "pure-Rust" in qvault.provider_name()


def test_keypair_generation_all_algorithms():
    for alg in ("ml-kem-768", "ml-dsa-65", "slh-dsa-sha2-128s"):
        pair = qvault.generate_keypair(alg)
        assert pair["algorithm"] == alg
        assert len(pair["public_key"]) > 0
        assert len(pair["private_key"]) > 0


def test_encrypt_decrypt_roundtrip():
    keys = qvault.generate_keypair("ml-kem-768")
    plaintext = b"python sdk roundtrip" * 1000
    container = qvault.encrypt(
        plaintext, keys["public_key"], filename="pt.bin", comment="pytest"
    )
    out = qvault.decrypt(container, keys["private_key"])
    assert out["plaintext"] == plaintext
    assert out["filename"] == "pt.bin"
    assert out["comment"] == "pytest"
    assert out["signature_verified"] is False


def test_wrong_key_rejected():
    keys = qvault.generate_keypair("ml-kem-768")
    other = qvault.generate_keypair("ml-kem-768")
    container = qvault.encrypt(b"secret", keys["public_key"])
    with pytest.raises(ValueError):
        qvault.decrypt(container, other["private_key"])


def test_tampered_container_rejected():
    keys = qvault.generate_keypair("ml-kem-768")
    container = bytearray(qvault.encrypt(b"secret", keys["public_key"]))
    container[len(container) // 2] ^= 0x01
    with pytest.raises(ValueError):
        qvault.decrypt(bytes(container), keys["private_key"])


def test_sign_verify_roundtrip():
    pair = qvault.generate_keypair("ml-dsa-65")
    sig = qvault.sign(b"message", pair["private_key"], "ml-dsa-65")
    assert qvault.verify(b"message", sig, pair["public_key"], "ml-dsa-65") is True
    assert qvault.verify(b"other", sig, pair["public_key"], "ml-dsa-65") is False


def test_fingerprint_is_48_bytes():
    pair = qvault.generate_keypair("ml-kem-768")
    assert len(qvault.key_fingerprint(pair["public_key"])) == 48


@requires_vectors
def test_interop_verify_ml_dsa_signature(vectors):
    v = vectors["ml_dsa_65"]
    message = unhex(vectors["sign_message_hex"])
    assert qvault.verify(
        message, unhex(v["signature_hex"]), unhex(v["public_key_hex"]), "ml-dsa-65"
    )


@requires_vectors
def test_interop_verify_slh_dsa_signature(vectors):
    v = vectors["slh_dsa_sha2_128s"]
    message = unhex(vectors["sign_message_hex"])
    assert qvault.verify(
        message, unhex(v["signature_hex"]), unhex(v["public_key_hex"]), "slh-dsa-sha2-128s"
    )


@requires_vectors
def test_interop_decrypt_rust_container(vectors):
    kem = vectors["ml_kem_768"]
    container = vectors["container"]
    out = qvault.decrypt(unhex(container["data_hex"]), unhex(kem["private_key_hex"]))
    assert hashlib.sha384(out["plaintext"]).hexdigest() == container[
        "plaintext_sha384_hex"
    ]
    assert out["filename"] == container["expected_filename"]
    assert out["comment"] == container["expected_comment"]
    assert out["signature_verified"] is True


@requires_vectors
def test_interop_inspect(vectors):
    info = qvault.inspect(unhex(vectors["container"]["data_hex"]))
    assert info["signature_algorithm"] == "ml-dsa-65"
    assert info["chunk_size"] == 65536
    assert len(info["recipient_fingerprint"]) == 48
