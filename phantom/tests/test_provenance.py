"""
P1 — Generation-binding derivation core (PHANTOM v3).

Tests the additive commit-then-beacon derivation:
    e   <- secret scalar in Z_L
    E   =  e * B                                  (entropy commitment)
    h   =  H(tag || beacon || E) mod L            (public tweak)
    x   =  8 * (e + h) mod L                       (derived secret scalar)
    pk  =  8 * (E + h*B)                            (publicly recomputable)

Core invariant under test: pk == x*B == 8*(E + h*B), i.e. the public key is
recomputable from (E, beacon, tag) alone with zero secret knowledge.
"""
import pytest

from phantom.core.provenance import ed25519 as ec
from phantom.core.provenance.derive import (
    generate_secret,
    derive_keypair,
    verify_gen,
    tweak,
    DerivationError,
)

# RFC 8032 canonical encoding of the ed25519 basepoint B.
_B_ENCODED = bytes.fromhex(
    "5866666666666666666666666666666666666666666666666666666666666666"
)


# --------------------------------------------------------------------------
# edwards25519 group primitives
# --------------------------------------------------------------------------

def test_basepoint_encodes_to_rfc8032_vector():
    assert ec.point_encode(ec.B) == _B_ENCODED


def test_scalar_mul_by_one_is_basepoint():
    assert ec.point_encode(ec.scalar_mul(1, ec.B)) == _B_ENCODED


def test_scalar_mul_by_group_order_is_identity():
    assert ec.is_identity(ec.scalar_mul(ec.L, ec.B))


def test_encode_decode_roundtrip():
    P = ec.scalar_mul(12345, ec.B)
    assert ec.point_encode(ec.point_decode(ec.point_encode(P))) == ec.point_encode(P)


def test_small_order_point_detected():
    # The 8-torsion identity is small order.
    assert ec.is_small_order(ec.IDENTITY)


# --------------------------------------------------------------------------
# derivation invariant — the paper's Theorem 1 (derivation soundness)
# --------------------------------------------------------------------------

def test_derived_pubkey_equals_scalar_times_basepoint():
    e = generate_secret()
    d = derive_keypair(e, beacon=b"beacon-round-42", domain_tag=b"enc")
    # pk == x*B (self-consistency of the derived scalar)
    assert ec.point_encode(ec.scalar_mul(d.x, ec.B)) == d.pk


def test_pubkey_is_publicly_recomputable_from_E_and_beacon():
    e = generate_secret()
    d = derive_keypair(e, beacon=b"beacon-round-42", domain_tag=b"enc")
    # Verifier knows only E, beacon, tag, pk — no secret. Must recompute pk.
    h = tweak(d.E, beacon=b"beacon-round-42", domain_tag=b"enc")
    recomputed = ec.point_encode(
        ec.scalar_mul(8, ec.point_add(ec.point_decode(d.E), ec.scalar_mul(h, ec.B)))
    )
    assert recomputed == d.pk


def test_verify_gen_accepts_honest_derivation():
    e = generate_secret()
    d = derive_keypair(e, beacon=b"round-7", domain_tag=b"sig")
    assert verify_gen(d.E, beacon=b"round-7", domain_tag=b"sig", pk=d.pk) is True


def test_verify_gen_rejects_wrong_pk():
    e = generate_secret()
    d = derive_keypair(e, beacon=b"round-7", domain_tag=b"sig")
    other = derive_keypair(generate_secret(), beacon=b"round-7", domain_tag=b"sig")
    assert verify_gen(d.E, beacon=b"round-7", domain_tag=b"sig", pk=other.pk) is False


# --------------------------------------------------------------------------
# binding properties
# --------------------------------------------------------------------------

def test_derivation_is_deterministic():
    e = generate_secret()
    a = derive_keypair(e, beacon=b"r1", domain_tag=b"enc")
    b = derive_keypair(e, beacon=b"r1", domain_tag=b"enc")
    assert a.pk == b.pk and a.x == b.x


def test_domain_separation_changes_key():
    e = generate_secret()
    enc = derive_keypair(e, beacon=b"r1", domain_tag=b"enc")
    sig = derive_keypair(e, beacon=b"r1", domain_tag=b"sig")
    assert enc.pk != sig.pk


def test_beacon_binding_changes_key():
    e = generate_secret()
    a = derive_keypair(e, beacon=b"round-1", domain_tag=b"enc")
    b = derive_keypair(e, beacon=b"round-2", domain_tag=b"enc")
    assert a.pk != b.pk


# --------------------------------------------------------------------------
# soundness guards (Fable's "5 mistakes" negative tests)
# --------------------------------------------------------------------------

def test_binding_verify_rejects_small_order_E():
    # An attacker offering a small-order E makes x = 8h publicly known.
    small_E = ec.point_encode(ec.IDENTITY)
    with pytest.raises(DerivationError):
        verify_gen(small_E, beacon=b"r1", domain_tag=b"enc", pk=_B_ENCODED)


def test_binding_tweak_binds_E():
    # h must depend on E. If two different E give the same tweak, the
    # post-hoc forgery E = x_target*B - h*B becomes possible.
    e1 = generate_secret()
    e2 = generate_secret()
    E1 = ec.point_encode(ec.scalar_mul(e1, ec.B))
    E2 = ec.point_encode(ec.scalar_mul(e2, ec.B))
    assert tweak(E1, beacon=b"r1", domain_tag=b"enc") != tweak(E2, beacon=b"r1", domain_tag=b"enc")


def test_binding_rejects_noncanonical_E_encoding():
    # y-coordinate >= p must be rejected (non-canonical encoding).
    noncanonical = (ec.P).to_bytes(32, "little")  # y = p, illegal
    with pytest.raises(DerivationError):
        verify_gen(noncanonical, beacon=b"r1", domain_tag=b"enc", pk=_B_ENCODED)
