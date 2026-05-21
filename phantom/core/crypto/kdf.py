from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


def derive_key(
    shared_secret: bytes,
    biography_commitment: bytes,
    info: bytes = b"PHANTOM-AES256GCM",
    length: int = 32,
) -> bytes:
    """HKDF-SHA256 with biography commitment as salt."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=biography_commitment,
        info=info,
        backend=default_backend(),
    )
    return hkdf.derive(shared_secret)
