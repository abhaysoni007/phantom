"""
Post-quantum key encapsulation: CRYSTALS-Kyber-768 (NIST FIPS 203 ML-KEM).
Hybrid: session_key = SHA3-256(classical_shared || kyber_shared || bio_commitment)
Breaking requires breaking BOTH X25519 AND Kyber-768 simultaneously.

Graceful fallback: if liboqs not installed, PQC_AVAILABLE = False.
Classical-only encryption still works — never hard crash.
"""
# STATUS: Prototype module. Envelope integration deferred to v0.2.
# flags field in envelope.py is hardcoded 0x0000 in v0.1.
import hashlib
import warnings

PQC_AVAILABLE = False
_KYBER_ALG = "Kyber768"

try:
    import oqs
    with oqs.KeyEncapsulation(_KYBER_ALG) as _test:
        _test.generate_keypair()
    PQC_AVAILABLE = True
except Exception:
    warnings.warn(
        "liboqs not available or Kyber768 not supported. "
        "Post-quantum encryption disabled. Install liboqs-python for PQC support.",
        ImportWarning,
        stacklevel=1,
    )


def kyber_keygen() -> tuple[bytes, bytes]:
    """Returns (public_key, secret_key). Raises RuntimeError if PQC unavailable."""
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not available — PQC disabled")
    import oqs
    with oqs.KeyEncapsulation(_KYBER_ALG) as kem:
        public_key = kem.generate_keypair()
        return public_key, kem.export_secret_key()


def kyber_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret_32bytes)."""
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not available — PQC disabled")
    import oqs
    with oqs.KeyEncapsulation(_KYBER_ALG) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)
        return ciphertext, hashlib.sha256(shared_secret).digest()


def kyber_decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Returns shared_secret_32bytes."""
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not available — PQC disabled")
    import oqs
    with oqs.KeyEncapsulation(_KYBER_ALG, secret_key=secret_key) as kem:
        return hashlib.sha256(kem.decap_secret(ciphertext)).digest()


def hybrid_session_key(
    classical_shared: bytes,
    kyber_shared: bytes,
    biography_commitment: bytes,
) -> bytes:
    """
    Combine classical ECDH + Kyber shared secrets via SHA3-256.
    Security: breaking requires breaking BOTH simultaneously.
    """
    return hashlib.sha3_256(classical_shared + kyber_shared + biography_commitment).digest()
