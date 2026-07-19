"""
Signing and key agreement over generation-bound raw scalars.

Standard Ed25519 (RFC 8032) derives the signing scalar from a seed via SHA-512.
PHANTOM v3 instead uses the *generation-bound* scalar x = 8*(e+h) directly, so
we implement raw-scalar signing whose output is byte-compatible with RFC 8032 —
any standard verifier accepts it. Nonces are deterministic:
    r = H("PHANTOM/v3/nonce" || x || msg) mod L.
"""
import hashlib

from phantom.core.provenance import ed25519 as ec

_NONCE_DOMAIN = b"PHANTOM/v3/nonce"


def _sha512_mod_L(*chunks: bytes) -> int:
    h = hashlib.sha512()
    for c in chunks:
        h.update(c)
    return int.from_bytes(h.digest(), "little") % ec.L


def raw_sign(x: int, pk: bytes, msg: bytes) -> bytes:
    """Produce an RFC 8032-compatible Ed25519 signature from raw scalar x.

    pk must equal point_encode(x*B). Returns R(32) || S(32), 64 bytes total.
    """
    x_bytes = (x % ec.L).to_bytes(32, "little")
    r = _sha512_mod_L(_NONCE_DOMAIN, x_bytes, msg)
    R = ec.point_encode(ec.scalar_mul(r, ec.B))
    k = _sha512_mod_L(R, pk, msg)          # RFC 8032: H(R || A || M)
    s = (r + k * x) % ec.L
    return R + s.to_bytes(32, "little")


def raw_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify an Ed25519 signature (cofactorless check S*B == R + k*A)."""
    if len(sig) != 64:
        return False
    R_bytes, s_bytes = sig[:32], sig[32:]
    s = int.from_bytes(s_bytes, "little")
    if s >= ec.L:
        return False
    try:
        A = ec.point_decode(pk)
        R_point = ec.point_decode(R_bytes)
    except ValueError:
        return False
    k = _sha512_mod_L(R_bytes, pk, msg)
    lhs = ec.point_encode(ec.scalar_mul(s, ec.B))
    rhs = ec.point_encode(ec.point_add(R_point, ec.scalar_mul(k, A)))
    return lhs == rhs


def ecdh_shared(x: int, peer_pk: bytes) -> bytes:
    """Edwards ECDH: shared = x * peer_pk, encoded to 32 bytes.

    Both derived scalars carry the cofactor factor 8, so the result lies in the
    prime-order subgroup and small-subgroup confinement does not apply.
    """
    peer_point = ec.point_decode(peer_pk)
    return ec.point_encode(ec.scalar_mul(x, peer_point))
