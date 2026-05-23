import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


CHUNK_SIZE = 65536
_CHUNK_AAD_PREFIX = b"PHANTOM-CHUNK-"


class AuthenticationError(Exception):
    pass


def _chunk_aad(index: int) -> bytes:
    """AAD for stream chunk at given index. Binds position — reordering fails GCM tag."""
    return _CHUNK_AAD_PREFIX + struct.pack(">Q", index)


def encrypt_bytes(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Returns (nonce, ciphertext). key must be 32 bytes. No AAD."""
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce, ct


def decrypt_bytes(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Raises AuthenticationError on tamper."""
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise AuthenticationError("Ciphertext authentication failed")


def encrypt_stream(key: bytes, data: bytes) -> list[tuple[bytes, bytes]]:
    """
    Chunk-based encryption with chunk-index AAD.
    Each chunk's GCM tag covers its position — reordering is detected.
    Returns list of (nonce, chunk_ct).
    """
    aes = AESGCM(key)
    chunks = []
    positions = range(0, len(data), CHUNK_SIZE) if data else [0]
    for idx, start in enumerate(positions):
        chunk = data[start:start + CHUNK_SIZE]
        nonce = os.urandom(12)
        ct = aes.encrypt(nonce, chunk, _chunk_aad(idx))
        chunks.append((nonce, ct))
    return chunks


def decrypt_stream(key: bytes, chunks: list[tuple[bytes, bytes]]) -> bytes:
    """Decrypts and verifies chunk ordering via AAD. Raises AuthenticationError on any mismatch."""
    aes = AESGCM(key)
    parts = []
    for idx, (nonce, ct) in enumerate(chunks):
        try:
            parts.append(aes.decrypt(nonce, ct, _chunk_aad(idx)))
        except InvalidTag:
            raise AuthenticationError(f"Stream chunk {idx} authentication failed — possible reorder or tamper")
    return b"".join(parts)
