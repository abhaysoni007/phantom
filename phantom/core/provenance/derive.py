"""
edwards25519 binding of the generation-binding transform.

This module is a thin binding of the group-generic transform (transform.py) to
the Ed25519Group instance — ed25519 is ONE instance of GenBind[Group], not a
bespoke implementation. The public API (generate_secret/derive_keypair/
verify_gen/tweak, DerivedKey, DerivationError) is preserved for the rest of the
protocol, which operates over edwards25519 keys.
"""
from phantom.core.provenance.groups import Ed25519Group
from phantom.core.provenance import transform as _t
from phantom.core.provenance.transform import DerivedKey, DerivationError  # re-export

_ED = Ed25519Group()


def generate_secret() -> int:
    return _t.generate_secret(_ED.order)


def tweak(E: bytes, beacon: bytes, domain_tag: bytes) -> int:
    return _t.tweak(E, beacon, domain_tag, _ED.order)


def derive_keypair(e: int, beacon: bytes, domain_tag: bytes) -> DerivedKey:
    return _t.derive_keypair(_ED, e, beacon, domain_tag)


def verify_gen(E: bytes, beacon: bytes, domain_tag: bytes, pk: bytes) -> bool:
    return _t.verify_gen(_ED, E, beacon, domain_tag, pk)


__all__ = [
    "generate_secret",
    "tweak",
    "derive_keypair",
    "verify_gen",
    "DerivedKey",
    "DerivationError",
]
