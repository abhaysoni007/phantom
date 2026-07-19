"""
Post-quantum key encapsulation: CRYSTALS-Kyber-768 (NIST FIPS 203 ML-KEM).

Hybrid combiner (GHP18-style):
    session_key = SHA3-256(classical_shared || kem_shared || transcript_hash)
Breaking confidentiality requires breaking BOTH the classical ECDH AND Kyber-768,
and the result is still bound to the v3 generation-binding transcript hash.

Graceful fallback: if liboqs is not installed, PQC_AVAILABLE = False and the
Kyber functions raise; the classical path is unaffected. The combiner itself is
pure hashing and always available.

STATUS: primitives + combiner implemented and tested. Wiring the Kyber
ciphertext into the .phantom envelope (flags bit 0) requires a Kyber public key
in the recipient keypair and is the remaining P4 step — pending a liboqs build
in the target environment.
"""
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
    kem_shared: bytes,
    transcript_hash: bytes,
) -> bytes:
    """
    Combine classical ECDH + Kyber shared secrets, bound to the v3 transcript
    hash, via SHA3-256. Breaking confidentiality requires breaking BOTH KEMs.
    Pure hashing — available regardless of liboqs.
    """
    return hashlib.sha3_256(classical_shared + kem_shared + transcript_hash).digest()
