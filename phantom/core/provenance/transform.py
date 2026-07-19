"""
The generation-binding transform, GenBind[Group].

Group-generic additive commit-then-beacon derivation:
    e   <- secret scalar in Z_order
    E   =  e * B
    h   =  H(tag || beacon || E) mod order
    x   =  cofactor * (e + h) mod order
    pk  =  cofactor * (E + h*B)  =  x * B

Given any Group with a public recomputation map, pk is recomputable from
(E, beacon) alone. The soundness and binding properties are proved at THIS
interface level (see DEFINITION.md), so they hold for every instance —
edwards25519, P-256, or any future group — not just one curve.
"""
import hashlib
import os
from dataclasses import dataclass


class DerivationError(Exception):
    pass


@dataclass(frozen=True)
class DerivedKey:
    e: int
    E: bytes
    h: int
    x: int
    pk: bytes


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def tweak(E: bytes, beacon: bytes, domain_tag: bytes, order: int) -> int:
    """h = H(tag || beacon || E) mod order, with injective field framing."""
    msg = _lp(b"PHANTOM/v3/tweak") + _lp(domain_tag) + _lp(beacon) + _lp(E)
    return int.from_bytes(hashlib.sha512(msg).digest(), "little") % order


def generate_secret(order: int) -> int:
    """Uniform secret scalar in [1, order-1] via wide reduction."""
    while True:
        e = int.from_bytes(os.urandom(64), "little") % order
        if e != 0:
            return e


def derive_keypair(group, e: int, beacon: bytes, domain_tag: bytes) -> DerivedKey:
    E = group.encode(group.scalar_base_mul(e))
    h = tweak(E, beacon, domain_tag, group.order)
    x = (group.cofactor * (e + h)) % group.order
    if x == 0:
        raise DerivationError("derived scalar is zero — regenerate e")
    pk = group.encode(group.scalar_base_mul(x))
    return DerivedKey(e=e, E=E, h=h, x=x, pk=pk)


def verify_gen(group, E: bytes, beacon: bytes, domain_tag: bytes, pk: bytes) -> bool:
    """Recompute pk from public (E, beacon); True iff it matches. Raises
    DerivationError on structurally invalid or small-order E."""
    try:
        E_point = group.decode(E)
    except ValueError as exc:
        raise DerivationError(f"invalid E encoding: {exc}") from exc
    if group.is_small_order(E_point):
        raise DerivationError("small-order E rejected (x would be publicly known)")
    h = tweak(E, beacon, domain_tag, group.order)
    recomputed = group.encode(
        group.scalar_mul(group.cofactor, group.add(E_point, group.scalar_base_mul(h)))
    )
    return recomputed == pk
