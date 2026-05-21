import os
import msgpack
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption
)
from phantom.core.primes.biography import PrimeBiography, generate_prime_with_biography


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

    def serialize(self) -> bytes:
        return msgpack.packb({
            "x25519_priv": self.x25519_private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            "ed25519_priv": self.ed25519_private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            "biography": self.biography.serialize(),
        }, use_bin_type=True)

    @classmethod
    def deserialize(cls, data: bytes) -> "PhantomKeyPair":
        p = msgpack.unpackb(data, raw=False)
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
