"""
Per-file ephemeral key agreement over edwards25519 (forward secrecy).

The recipient's long-term encryption key (pk_enc) is generation-bound; the
per-file ephemeral scalar is transient and discarded after use, giving forward
secrecy. The HKDF salt is the recipient's transcript hash, so the session key
is bound to how the recipient's key was generated.
"""
from phantom.core.crypto.kdf import derive_key
from phantom.core.provenance.derive import generate_secret
from phantom.core.provenance.sign import ecdh_shared
from phantom.core.provenance import ed25519 as ec


def ephemeral_ecdh(recipient_pk_enc: bytes, salt: bytes):
    """Sender side: fresh ephemeral key, returns (ephemeral_pub, session_key)."""
    eph = generate_secret()
    eph_pub = ec.point_encode(ec.scalar_mul(eph, ec.B))
    shared = ecdh_shared(eph, recipient_pk_enc)
    return eph_pub, derive_key(shared, salt)


def recipient_ecdh(x_enc: int, ephemeral_pub: bytes, salt: bytes) -> bytes:
    """Recipient side: reconstruct the session key from the ephemeral pubkey."""
    shared = ecdh_shared(x_enc, ephemeral_pub)
    return derive_key(shared, salt)
