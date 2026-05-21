WITNESSES_20 = [2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71]


def _witness(n: int, a: int) -> bool:
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    x = pow(a, d, n)
    if x == 1 or x == n - 1:
        return False
    for _ in range(r - 1):
        x = pow(x, 2, n)
        if x == n - 1:
            return False
    return True


def is_miller_rabin_prime(n: int) -> bool:
    if n < 2: return False
    if n in (2, 3): return True
    if n % 2 == 0: return False
    for p in [3,5,7,11,13,17,19,23,29,31]:
        if n == p: return True
        if n % p == 0: return False
    return not any(_witness(n, a) for a in WITNESSES_20 if a < n)
