"""
P1 (cont.) — raw-scalar Ed25519 signing and Edwards ECDH over derived keys.

Golden property: a signature produced from our derived raw scalar must verify
under the STANDARD library Ed25519 verifier (cryptography). This cross-checks
the entire pure-Python edwards25519 implementation against a reference.
"""
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

from phantom.core.provenance import ed25519 as ec
from phantom.core.provenance.derive import generate_secret, derive_keypair
from phantom.core.provenance.sign import raw_sign, raw_verify, ecdh_shared


# --------------------------------------------------------------------------
# raw-scalar Ed25519 signing (RFC 8032 compatible output)
# --------------------------------------------------------------------------

def test_signature_verifies_under_standard_library():
    d = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"sig")
    msg = b"attest this message"
    sig = raw_sign(d.x, d.pk, msg)
    # The killer test: standard RFC 8032 verifier must accept our signature.
    Ed25519PublicKey.from_public_bytes(d.pk).verify(sig, msg)


def test_signature_is_64_bytes():
    d = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"sig")
    assert len(raw_sign(d.x, d.pk, b"m")) == 64


def test_signature_deterministic():
    d = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"sig")
    assert raw_sign(d.x, d.pk, b"m") == raw_sign(d.x, d.pk, b"m")


def test_standard_verifier_rejects_tampered_message():
    d = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"sig")
    sig = raw_sign(d.x, d.pk, b"original")
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(d.pk).verify(sig, b"tampered")


def test_raw_verify_roundtrip():
    d = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"sig")
    sig = raw_sign(d.x, d.pk, b"hello")
    assert raw_verify(d.pk, b"hello", sig) is True
    assert raw_verify(d.pk, b"goodbye", sig) is False


# --------------------------------------------------------------------------
# Edwards ECDH over derived keys
# --------------------------------------------------------------------------

def test_ecdh_agrees_both_directions():
    a = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"enc")
    b = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"enc")
    # Alice(x_a, pk_b) and Bob(x_b, pk_a) must agree.
    assert ecdh_shared(a.x, b.pk) == ecdh_shared(b.x, a.pk)


def test_ecdh_shared_is_32_bytes():
    a = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"enc")
    b = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"enc")
    assert len(ecdh_shared(a.x, b.pk)) == 32


def test_ecdh_differs_for_different_peers():
    a = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"enc")
    b = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"enc")
    c = derive_keypair(generate_secret(), beacon=b"r1", domain_tag=b"enc")
    assert ecdh_shared(a.x, b.pk) != ecdh_shared(a.x, c.pk)
