import os
import msgpack
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from argon2.low_level import hash_secret_raw, Type
from phantom.core.primes.biography import PrimeBiography, generate_prime_with_biography

# Argon2id parameters — OWASP recommended minimums for interactive use
_ARGON2_TIME_COST = 3
_ARGON2_MEMORY_COST = 65536   # 64 MiB
_ARGON2_PARALLELISM = 4
_ARGON2_HASH_LEN = 32
_ARGON2_SALT_LEN = 16
_KEY_FILE_MAGIC_PLAIN = b"\x50\x4B\x50\x4C"   # PKPL — plaintext
_KEY_FILE_MAGIC_ENC   = b"\x50\x4B\x45\x4E"   # PKEN — encrypted


class KeyDecryptionError(Exception):
    pass


def _argon2id_key(passphrase: str, salt: bytes) -> bytes:
    """Derive 32-byte key from passphrase + salt via Argon2id."""
    return hash_secret_raw(
        secret=passphrase.encode(),
        salt=salt,
        time_cost=_ARGON2_TIME_COST,
        memory_cost=_ARGON2_MEMORY_COST,
        parallelism=_ARGON2_PARALLELISM,
        hash_len=_ARGON2_HASH_LEN,
        type=Type.ID,
    )


class PhantomKeyPair:
    def __init__(self, x25519_private, ed25519_private, biography: PrimeBiography):
        self.x25519_private = x25519_private
        self.ed25519_private = ed25519_private
        self.biography = biography

    @property
    def x25519_public_bytes(self) -> bytes:
        return self.x25519_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def ed25519_public_bytes(self) -> bytes:
        return self.ed25519_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def serialize(self, passphrase: str | None = None) -> bytes:
        """
        Serialize keypair to bytes, always encrypted with Argon2id + AES-256-GCM.
        Format (encrypted):  MAGIC(4) | salt(16) | nonce(12) | ciphertext
        Passphrase is required and must be at least 8 characters.
        """
        if not passphrase or len(passphrase) < 8:
            raise ValueError("Passphrase required and must be at least 8 characters")
        payload = msgpack.packb({
            "x25519_priv": self.x25519_private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            "ed25519_priv": self.ed25519_private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            "biography": self.biography.serialize(),
        }, use_bin_type=True)
        salt = os.urandom(_ARGON2_SALT_LEN)
        key = _argon2id_key(passphrase, salt)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, payload, None)
        return _KEY_FILE_MAGIC_ENC + salt + nonce + ct

    @classmethod
    def deserialize(cls, data: bytes, passphrase: str | None = None) -> "PhantomKeyPair":
        """
        Deserialize keypair. Pass passphrase if key file is encrypted.
        Raises KeyDecryptionError on wrong passphrase or tampered file.
        """
        magic = data[:4]
        if magic == _KEY_FILE_MAGIC_ENC:
            if passphrase is None:
                raise KeyDecryptionError("Key file is encrypted — passphrase required")
            salt = data[4:20]
            nonce = data[20:32]
            ct = data[32:]
            key = _argon2id_key(passphrase, salt)
            try:
                payload = AESGCM(key).decrypt(nonce, ct, None)
            except InvalidTag:
                raise KeyDecryptionError("Wrong passphrase or corrupted key file")
        elif magic == _KEY_FILE_MAGIC_PLAIN:
            payload = data[4:]
        else:
            # Legacy: no magic bytes — raw msgpack (backwards compat)
            payload = data

        p = msgpack.unpackb(payload, raw=False)
        return cls(
            X25519PrivateKey.from_private_bytes(p["x25519_priv"]),
            Ed25519PrivateKey.from_private_bytes(p["ed25519_priv"]),
            PrimeBiography.deserialize(p["biography"]),
        )


def generate_keypair(bit_length: int = 128) -> PhantomKeyPair:
    """Generate X25519+Ed25519 keypair bound to a prime biography."""
    _, biography = generate_prime_with_biography(bit_length, safe=True)
    x25519 = X25519PrivateKey.generate()
    ed25519 = Ed25519PrivateKey.generate()
    return PhantomKeyPair(x25519, ed25519, biography)
