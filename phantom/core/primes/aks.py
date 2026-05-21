import math
from typing import Optional


def is_perfect_power(n: int) -> bool:
    if n < 4: return False
    for b in range(2, int(math.log2(n)) + 2):
        lo, hi = 1, int(n ** (1.0 / b)) + 2
        while lo <= hi:
            mid = (lo + hi) // 2
            p = mid ** b
            if p == n: return True
            elif p < n: lo = mid + 1
            else: hi = mid - 1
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
