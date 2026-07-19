"""
Pure-Python edwards25519 group arithmetic (RFC 8032).

Dependency-free reference implementation used for generation-binding key
derivation and verification. Points use extended homogeneous coordinates
(X, Y, Z, T) with x = X/Z, y = Y/Z, T = XY/Z.

NOTE (stated limitation): this implementation is NOT constant-time. It is used
for keygen and public verification, where inputs are either public or one-shot;
per-file DH may route through it as a fallback. A libsodium-backed constant-time
path (crypto_scalarmult_ed25519_noclamp) is the intended production route.
"""

# Field prime and group order.
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493

_d = (-121665 * pow(121666, P - 2, P)) % P          # curve constant
_I = pow(2, (P - 1) // 4, P)                         # sqrt(-1) mod P

# Extended-coordinate points: (X, Y, Z, T).
IDENTITY = (0, 1, 1, 0)


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


def point_add(Pt, Qt):
    x1, y1, z1, t1 = Pt
    x2, y2, z2, t2 = Qt
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * _d % P
    dd = 2 * z1 * z2 % P
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def scalar_mul(k: int, Pt):
    """Compute k*Pt via double-and-add. k is reduced mod L."""
    k %= L
    result = IDENTITY
    addend = Pt
    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def _affine(Pt):
    x, y, z, _ = Pt
    zi = _inv(z)
    return (x * zi % P, y * zi % P)


def is_identity(Pt) -> bool:
    ax, ay = _affine(Pt)
    return ax == 0 and ay == 1


def is_small_order(Pt) -> bool:
    """True iff the point's order divides the cofactor 8 (low-order point)."""
    return is_identity(scalar_mul(8, Pt))


def point_encode(Pt) -> bytes:
    ax, ay = _affine(Pt)
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * _I % P
    if (x * x - xx) % P != 0:
        raise ValueError("point not on curve")
    return x


def point_decode(b: bytes):
    if len(b) != 32:
        raise ValueError("encoded point must be 32 bytes")
    val = int.from_bytes(b, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    if y >= P:
        raise ValueError("non-canonical y coordinate (y >= p)")
    x = _xrecover(y)
    if x & 1 != sign:
        x = P - x
    return (x, y, 1, x * y % P)


# Basepoint B: By = 4/5 mod P, Bx = xrecover(By) with sign bit 0.
_By = 4 * _inv(5) % P
_Bx = _xrecover(_By)
if _Bx & 1:
    _Bx = P - _Bx
B = (_Bx, _By, 1, _Bx * _By % P)
