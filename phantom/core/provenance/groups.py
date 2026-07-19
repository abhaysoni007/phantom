"""
Group instances for the generation-binding transform.

A Group exposes exactly what the transform needs:
    order, cofactor, identity,
    scalar_base_mul(k), scalar_mul(k, P), add(P, Q),
    encode(P) -> bytes, decode(bytes) -> P, is_small_order(P) -> bool

Two genuinely different instances are provided to demonstrate that the
transform is group-generic, not a Curve25519 trick:
  - Ed25519Group : twisted Edwards, cofactor 8   (wraps the existing curve code)
  - P256Group    : short-Weierstrass NIST P-256, cofactor 1, distinct field

Boundary (stated, not hidden): the transform needs a cheap public recomputation
map pk = c*(E + h*B). Lattice KEMs (ML-KEM/Kyber) have no such algebraic map, so
they are out of scope for direct binding (they bind transitively via a signed
identity key instead).
"""
from phantom.core.provenance import ed25519 as _ec


class Ed25519Group:
    order = _ec.L
    cofactor = 8
    identity = _ec.IDENTITY

    def scalar_base_mul(self, k):
        return _ec.scalar_mul(k, _ec.B)

    def scalar_mul(self, k, P):
        return _ec.scalar_mul(k, P)

    def add(self, P, Q):
        return _ec.point_add(P, Q)

    def encode(self, P):
        return _ec.point_encode(P)

    def decode(self, b):
        return _ec.point_decode(b)

    def is_small_order(self, P):
        return _ec.is_small_order(P)


# --- NIST P-256 (secp256r1), short-Weierstrass y^2 = x^3 + a*x + b -----------

_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


class P256Group:
    """Pure-Python secp256r1. Identity is None; points are (x, y) tuples."""

    order = _N
    cofactor = 1
    identity = None
    _G = (_GX, _GY)

    def add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2 and (y1 + y2) % _P == 0:
            return None
        if P == Q:
            m = (3 * x1 * x1 + _A) * pow(2 * y1, _P - 2, _P) % _P
        else:
            m = (y2 - y1) * pow(x2 - x1, _P - 2, _P) % _P
        x3 = (m * m - x1 - x2) % _P
        y3 = (m * (x1 - x3) - y1) % _P
        return (x3, y3)

    def scalar_mul(self, k, P):
        k %= _N
        R = None
        addend = P
        while k > 0:
            if k & 1:
                R = self.add(R, addend)
            addend = self.add(addend, addend)
            k >>= 1
        return R

    def scalar_base_mul(self, k):
        return self.scalar_mul(k, self._G)

    def is_small_order(self, P):
        return P is None   # cofactor 1: only the identity has order dividing 1

    def point_xy(self, P):
        return P

    def encode(self, P):
        if P is None:
            return b"\x00" * 33
        x, y = P
        return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")

    def decode(self, b):
        if len(b) != 33:
            raise ValueError("P-256 point must be 33 bytes (compressed)")
        if b == b"\x00" * 33:
            return None
        prefix = b[0]
        if prefix not in (0x02, 0x03):
            raise ValueError("bad compression prefix")
        x = int.from_bytes(b[1:], "big")
        if x >= _P:
            raise ValueError("non-canonical x (x >= p)")
        rhs = (x * x * x + _A * x + _B) % _P
        y = pow(rhs, (_P + 1) // 4, _P)   # p = 3 mod 4
        if (y * y) % _P != rhs:
            raise ValueError("x is not on the curve")
        if (y & 1) != (prefix & 1):
            y = _P - y
        return (x, y)
