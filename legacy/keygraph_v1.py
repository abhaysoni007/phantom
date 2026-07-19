"""Generational key chain: each key signs successor's biography commitment."""
import msgpack
from phantom.core.crypto.signatures import sign, verify
from phantom.core.crypto.keys import PhantomKeyPair


def sign_successor(parent: PhantomKeyPair, child: PhantomKeyPair) -> bytes:
    """Parent signs child's biography commitment. Returns signature."""
    return sign(parent.ed25519_private, child.biography.commitment)


def verify_ancestry(parent_pubkey_bytes: bytes, child: PhantomKeyPair, signature: bytes) -> bool:
    """Verify parent signed child's biography commitment."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    parent_pub = Ed25519PublicKey.from_public_bytes(parent_pubkey_bytes)
    return verify(parent_pub, child.biography.commitment, signature)


def build_chain(keypairs: list[PhantomKeyPair]) -> list[bytes]:
    """Build signature chain: keypairs[i] signs keypairs[i+1]. Returns list of sigs."""
    sigs = []
    for i in range(len(keypairs) - 1):
        sigs.append(sign_successor(keypairs[i], keypairs[i+1]))
    return sigs


def verify_chain(keypairs: list[PhantomKeyPair], sigs: list[bytes]) -> bool:
    """Verify full ancestry chain."""
    if len(sigs) != len(keypairs) - 1:
        return False
    for i, sig in enumerate(sigs):
        if not verify_ancestry(keypairs[i].ed25519_public_bytes, keypairs[i+1], sig):
            return False
    return True
