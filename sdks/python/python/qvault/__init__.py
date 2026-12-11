"""QVault Python SDK.

Post-quantum encrypted `.qvault` containers using ML-KEM-768,
ML-DSA-65, and SLH-DSA-SHA2-128s. All cryptography runs locally inside
this extension module; key material and plaintext never leave the
process.
"""

from ._qvault import (
    decrypt,
    encrypt,
    generate_keypair,
    inspect,
    key_fingerprint,
    provider_name,
    sign,
    verify,
)

__all__ = [
    "decrypt",
    "encrypt",
    "generate_keypair",
    "inspect",
    "key_fingerprint",
    "provider_name",
    "sign",
    "verify",
]
