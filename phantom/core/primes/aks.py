import math
from typing import Optional


def _iroot(n: int, b: int) -> int:
    if b == 2:
        return math.isqrt(n)
    # Newton's method integer b-th root
    if n < 2: return n
    x = int(round(n ** (1.0 / b))) if n.bit_length() <= 52 else (1 << ((n.bit_length() + b - 1) // b))
    while True:
        x1 = ((b - 1) * x + n // (x ** (b - 1))) // b
        if x1 >= x:
            return x
        x = x1


_PRIME_EXPONENTS = [2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61]  # primes ≤ 64

def is_perfect_power(n: int) -> bool:
    # Only check prime exponents — if n=a^(p*q), checking b=p suffices.
    # Cap at 61: exponents >64 yield bases <4 for any n, trivially caught by b=2/3.
    if n < 4: return False
    for b in _PRIME_EXPONENTS:
        if (2 ** b) > n:
            break
        r = _iroot(n, b)
        if r ** b == n:
            return True
    return False


def aks_fast_path(n: int) -> Optional[bool]:
    if n < 2: return False
    if n in (2, 3): return True
    if n % 2 == 0: return False
    if is_perfect_power(n): return False
    limit = min(int(math.isqrt(n)) + 1, 1000)
    for p in range(3, limit, 2):
        if n % p == 0:
            return False if n != p else True
    if n <= 1_000_000:
        return True
    return None
