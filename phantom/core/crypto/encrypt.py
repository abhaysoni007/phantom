import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


CHUNK_SIZE = 65536


class AuthenticationError(Exception):
    pass


def encrypt_bytes(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Returns (nonce, ciphertext). key must be 32 bytes."""
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce, ct


def decrypt_bytes(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Raises AuthenticationError on tamper."""
    from cryptography.exceptions import InvalidTag
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise AuthenticationError("Ciphertext authentication failed")


def encrypt_stream(key: bytes, data: bytes) -> list[tuple[bytes, bytes]]:
    """Chunk-based encryption. Returns list of (nonce, chunk_ct)."""
    chunks = []
    for i in range(0, len(data), CHUNK_SIZE):
        chunk = data[i:i + CHUNK_SIZE]
        chunks.append(encrypt_bytes(key, chunk))
    return chunks if chunks else [encrypt_bytes(key, b"")]


def decrypt_stream(key: bytes, chunks: list[tuple[bytes, bytes]]) -> bytes:
    parts = [decrypt_bytes(key, nonce, ct) for nonce, ct in chunks]
    return b"".join(parts)
