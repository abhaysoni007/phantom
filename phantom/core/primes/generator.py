from phantom.core.primes.csprng import get_random_bits
from phantom.core.primes.miller_rabin import is_miller_rabin_prime
from phantom.core.primes.lucas import is_lucas_prime
from phantom.core.primes.aks import aks_fast_path


def is_probable_prime(n: int) -> bool:
    aks = aks_fast_path(n)
    if aks is False: return False
    if aks is True: return True
    return is_miller_rabin_prime(n) and is_lucas_prime(n)


def is_safe_prime(p: int) -> bool:
    return is_probable_prime(p) and is_probable_prime((p - 1) // 2)


def generate_prime(bit_length: int) -> int:
    if bit_length < 8: raise ValueError("bit_length >= 8")
    while True:
        c = get_random_bits(bit_length, force_top_bit=True) | 1
        if is_probable_prime(c):
            return c


def generate_safe_prime(bit_length: int) -> int:
    if bit_length < 8: raise ValueError("bit_length >= 8")
    while True:
        q = get_random_bits(bit_length - 1, force_top_bit=True) | 1
        if not is_probable_prime(q): continue
        p = 2 * q + 1
        if p.bit_length() == bit_length and is_probable_prime(p):
            return p
