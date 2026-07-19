"""
Generation-binding key derivation (PHANTOM v3, additive commit-then-beacon).

    e   <- secret scalar in Z_L                    (generator's local entropy)
    E   =  e * B                                    (entropy commitment, public)
    h   =  H(tag || beacon || E) mod L              (public tweak)
    x   =  8 * (e + h) mod L                         (derived secret scalar)
    pk  =  8 * (E + h*B)  =  x * B                    (publicly recomputable)

The verifier, knowing only (E, beacon, tag, pk), recomputes pk and accepts iff
it matches. No secret, no proof bytes. Security of anti-steering rests on the
beacon being unpredictable at commitment time (see the beacon-sandwich layer).
"""
import hashlib
import os
from dataclasses import dataclass

from phantom.core.provenance import ed25519 as ec


class DerivationError(Exception):
    pass


@dataclass(frozen=True)
class DerivedKey:
    e: int          # secret entropy scalar (keep private)
    E: bytes        # entropy commitment E = e*B (32B, public)
    h: int          # public tweak
    x: int          # derived secret scalar (keep private)
    pk: bytes       # derived public key (32B)


def _lp(b: bytes) -> bytes:
    """Length-prefix a field to make concatenation injective."""
    return len(b).to_bytes(4, "big") + b


def tweak(E: bytes, beacon: bytes, domain_tag: bytes) -> int:
    """h = H(tag || beacon || E) mod L, with injective field framing.

    Binds the tweak to E: without this, an attacker who sees h could forge
    E = x_target*B - h*B and steer the key. E is length-prefixed and included.
    """
    msg = (
        _lp(b"PHANTOM/v3/tweak")
        + _lp(domain_tag)
        + _lp(beacon)
        + _lp(E)
    )
    return int.from_bytes(hashlib.sha512(msg).digest(), "little") % ec.L


def generate_secret() -> int:
    """Draw a uniform secret scalar in [1, L-1] via wide reduction."""
    while True:
        e = int.from_bytes(os.urandom(64), "little") % ec.L
        if e != 0:
            return e


def derive_keypair(e: int, beacon: bytes, domain_tag: bytes) -> DerivedKey:
    E = ec.point_encode(ec.scalar_mul(e, ec.B))
    h = tweak(E, beacon, domain_tag)
    x = (8 * (e + h)) % ec.L
    if x == 0:
        raise DerivationError("derived scalar is zero — regenerate e")
    pk = ec.point_encode(ec.scalar_mul(x, ec.B))
    return DerivedKey(e=e, E=E, h=h, x=x, pk=pk)


def verify_gen(E: bytes, beacon: bytes, domain_tag: bytes, pk: bytes) -> bool:
    """Recompute pk from public (E, beacon, tag); return True iff it matches.

    Raises DerivationError on structurally invalid E (non-canonical encoding,
    off-curve, or small-order) — these are rejections, not mismatches.
    """
    try:
        E_point = ec.point_decode(E)
    except ValueError as exc:
        raise DerivationError(f"invalid E encoding: {exc}") from exc
    if ec.is_small_order(E_point):
        raise DerivationError("small-order E rejected (x would be publicly known)")
    h = tweak(E, beacon, domain_tag)
    recomputed = ec.point_encode(
        ec.scalar_mul(8, ec.point_add(E_point, ec.scalar_mul(h, ec.B)))
    )
    return recomputed == pk
