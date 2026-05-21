import os
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from phantom.core.crypto.kdf import derive_key


def ephemeral_ecdh(recipient_public_bytes: bytes, biography_commitment: bytes) -> tuple[bytes, bytes]:
    """
    Generate ephemeral X25519 keypair, ECDH with recipient public key.
    Returns (ephemeral_public_bytes, derived_session_key).
    """
    ephemeral = X25519PrivateKey.generate()
    recipient_pub = X25519PublicKey.from_public_bytes(recipient_public_bytes)
    shared = ephemeral.exchange(recipient_pub)
    session_key = derive_key(shared, biography_commitment)
    pub_bytes = ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return pub_bytes, session_key


def recipient_ecdh(
    recipient_private,
    ephemeral_public_bytes: bytes,
    biography_commitment: bytes,
) -> bytes:
    """Recipient derives same session key from ephemeral public + own private."""
    ephemeral_pub = X25519PublicKey.from_public_bytes(ephemeral_public_bytes)
    shared = recipient_private.exchange(ephemeral_pub)
    return derive_key(shared, biography_commitment)
