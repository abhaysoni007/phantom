import json
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from phantom.core.primes.miller_rabin import is_miller_rabin_prime, WITNESSES_20
from phantom.core.primes.lucas import jacobi_symbol, is_lucas_prime
from phantom.core.primes.aks import is_perfect_power, aks_fast_path
from phantom.core.primes.generator import generate_prime, generate_safe_prime, is_safe_prime, is_probable_prime

VECTORS = json.load(open("phantom/tests/test_vectors/primes.json"))

# Miller-Rabin
def test_mr_witnesses_count(): assert len(WITNESSES_20) == 20
def test_mr_small_primes():
    for p in VECTORS["small_primes"]: assert is_miller_rabin_prime(p)
def test_mr_small_composites():
    for c in VECTORS["small_composites"]: assert not is_miller_rabin_prime(c)
def test_mr_pseudoprimes():
    for n in VECTORS["strong_pseudoprimes_base2"]: assert not is_miller_rabin_prime(n)
def test_mr_mersenne(): assert is_miller_rabin_prime(2**521 - 1)
def test_mr_even_large(): assert not is_miller_rabin_prime(2**512)

@given(st.integers(min_value=4, max_value=10**9).filter(lambda n: n % 2 == 0))
@settings(max_examples=100)
def test_mr_even_composites_fail(n): assert not is_miller_rabin_prime(n)

# Lucas
def test_jacobi_known():
    assert jacobi_symbol(1, 3) == 1
    assert jacobi_symbol(30, 59) == -1
    assert jacobi_symbol(3, 7) == -1
def test_lucas_small_primes():
    for p in [5,7,11,13,17,19,23,29,31]: assert is_lucas_prime(p)
def test_lucas_composites():
    for c in [4,6,8,9,10,15,25,35,49]: assert not is_lucas_prime(c)
def test_lucas_mersenne(): assert is_lucas_prime(2**521 - 1)

# AKS
def test_perfect_power():
    for n in [8,27,64,100]: assert is_perfect_power(n)
    for n in [7,11,15]: assert not is_perfect_power(n)
def test_aks_perfect_powers_composite():
    assert aks_fast_path(8) == False
    assert aks_fast_path(27) == False
def test_aks_even(): assert aks_fast_path(4) == False

# Generator
def test_generate_prime_bits():
    p = generate_prime(128)
    assert p.bit_length() == 128
    assert is_probable_prime(p)

def test_is_safe_prime_known():
    for sp in [11,23,47,59,83,107,167,179]: assert is_safe_prime(sp)
    assert not is_safe_prime(13)

def test_generate_safe_prime_128():
    p = generate_safe_prime(128)
    assert p.bit_length() == 128
    assert is_probable_prime(p)
    assert is_probable_prime((p-1)//2)

@pytest.mark.slow
def test_generate_safe_prime_512():
    p = generate_safe_prime(512)
    assert p.bit_length() == 512
    assert is_probable_prime((p-1)//2)
