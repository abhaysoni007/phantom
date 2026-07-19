"""
P0 — the generation-binding transform as a GROUP-GENERIC construction.

The additive commit-then-beacon derivation is not a Curve25519 trick: it works
in any prime-order (or known-cofactor) group with a recomputation map. These
tests run the FULL derivation + binding suite against TWO genuinely different
groups — twisted Edwards edwards25519 (cofactor 8) and short-Weierstrass NIST
P-256 (cofactor 1, different field, different curve form) — via one abstract
interface. Two instances = a transform, not a scheme.
"""
import pytest
from cryptography.hazmat.primitives.asymmetric import ec as _cec

from phantom.core.provenance.groups import Ed25519Group, P256Group
from phantom.core.provenance.transform import (
    generate_secret,
    derive_keypair,
    verify_gen,
    tweak,
    DerivationError,
)

GROUPS = [Ed25519Group(), P256Group()]
IDS = ["ed25519", "p256"]


# ---------------------------------------------------------------- P-256 golden

def test_p256_matches_reference_library():
    """Pure-Python P-256 base-point mul must match the cryptography library."""
    g = P256Group()
    priv = _cec.generate_private_key(_cec.SECP256R1())
    d = priv.private_numbers().private_value
    nums = priv.public_key().public_numbers()
    assert g.point_xy(g.scalar_base_mul(d)) == (nums.x, nums.y)


# ---------------------------------------------------------------- transform

@pytest.mark.parametrize("g", GROUPS, ids=IDS)
def test_pubkey_recomputable_from_E_and_beacon(g):
    e = generate_secret(g.order)
    d = derive_keypair(g, e, beacon=b"round-42", domain_tag=b"enc")
    h = tweak(d.E, beacon=b"round-42", domain_tag=b"enc", order=g.order)
    recomputed = g.encode(
        g.scalar_mul(g.cofactor, g.add(g.decode(d.E), g.scalar_base_mul(h)))
    )
    assert recomputed == d.pk


@pytest.mark.parametrize("g", GROUPS, ids=IDS)
def test_verify_gen_accepts_honest(g):
    d = derive_keypair(g, generate_secret(g.order), beacon=b"r7", domain_tag=b"sig")
    assert verify_gen(g, d.E, beacon=b"r7", domain_tag=b"sig", pk=d.pk) is True


@pytest.mark.parametrize("g", GROUPS, ids=IDS)
def test_verify_gen_rejects_wrong_pk(g):
    d = derive_keypair(g, generate_secret(g.order), beacon=b"r7", domain_tag=b"sig")
    other = derive_keypair(g, generate_secret(g.order), beacon=b"r7", domain_tag=b"sig")
    assert verify_gen(g, d.E, beacon=b"r7", domain_tag=b"sig", pk=other.pk) is False


@pytest.mark.parametrize("g", GROUPS, ids=IDS)
def test_deterministic(g):
    e = generate_secret(g.order)
    a = derive_keypair(g, e, beacon=b"r1", domain_tag=b"enc")
    b = derive_keypair(g, e, beacon=b"r1", domain_tag=b"enc")
    assert a.pk == b.pk and a.x == b.x


@pytest.mark.parametrize("g", GROUPS, ids=IDS)
def test_domain_separation(g):
    e = generate_secret(g.order)
    assert derive_keypair(g, e, b"r1", b"enc").pk != derive_keypair(g, e, b"r1", b"sig").pk


@pytest.mark.parametrize("g", GROUPS, ids=IDS)
def test_beacon_binding(g):
    e = generate_secret(g.order)
    assert derive_keypair(g, e, b"r1", b"enc").pk != derive_keypair(g, e, b"r2", b"enc").pk


@pytest.mark.parametrize("g", GROUPS, ids=IDS)
def test_tweak_binds_E(g):
    e1, e2 = generate_secret(g.order), generate_secret(g.order)
    E1 = g.encode(g.scalar_base_mul(e1))
    E2 = g.encode(g.scalar_base_mul(e2))
    assert tweak(E1, b"r1", b"enc", g.order) != tweak(E2, b"r1", b"enc", g.order)


@pytest.mark.parametrize("g", GROUPS, ids=IDS)
def test_small_order_E_rejected(g):
    small = g.encode(g.identity)
    with pytest.raises(DerivationError):
        verify_gen(g, small, beacon=b"r1", domain_tag=b"enc", pk=b"\x00" * 32)
