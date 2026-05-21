def jacobi_symbol(a: int, n: int) -> int:
    if n <= 0 or n % 2 == 0:
        raise ValueError("n must be positive odd")
    a = a % n
    result = 1
    while a != 0:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a = a % n
    return result if n == 1 else 0


def _find_params(n: int):
    # Selfridge Method A: 5, -7, 9, -11, 13, -15, ...
    pos, neg = 5, 7
    for _ in range(50):
        for d in (pos, -neg):
            j = jacobi_symbol(d, n)
            if j == -1:
                return 1, (1 - d) // 4, d
            if j == 0 and d % n != 0:
                return None
        pos += 4
        neg += 4
    return None


def is_lucas_prime(n: int) -> bool:
    if n < 2: return False
    if n in (2, 3, 5): return True
    if n % 2 == 0 or n % 3 == 0 or n % 5 == 0:
        return False
    params = _find_params(n)
    if params is None:
        return False
    P, Q, D = params
    delta = n + 1
    s, d = 0, delta
    while d % 2 == 0:
        d //= 2
        s += 1
    inv2 = pow(2, n - 2, n)
    bits = bin(d)[2:]
    U, V, Qk = 1, P, Q % n
    for bit in bits[1:]:
        U = U * V % n
        V = (V * V - 2 * Qk) % n
        Qk = Qk * Qk % n
        if bit == '1':
            nu = (P * U + V) * inv2 % n
            nv = (D * U + P * V) * inv2 % n
            U, V, Qk = nu, nv, Qk * Q % n
    if U == 0:
        return True
    for _ in range(s - 1):
        if V == 0:
            return True
        V = (V * V - 2 * Qk) % n
        Qk = Qk * Qk % n
    return V == 0
