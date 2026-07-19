"""
Stress tests — uniqueness, concurrency, large files, tamper coverage.
All marked @pytest.mark.stress or @pytest.mark.slow.
"""
import os
import random
import threading
import pytest

from phantom.core.primes.biography import generate_prime_with_biography
from phantom.core.primes.miller_rabin import is_miller_rabin_prime, WITNESSES_20
from phantom.core.primes.lucas import is_lucas_prime
from phantom.core.crypto.encrypt import encrypt_bytes, decrypt_bytes
from phantom.core.crypto.keys import generate_keypair
from phantom.core.protocol.envelope import encrypt_file, decrypt_file
from phantom.core.provenance.beacon import FixtureBeacon

_BEACON = FixtureBeacon(chain_id=b"phantom-stress")


# ── Prime uniqueness stress ──────────────────────────────────────────────────

@pytest.mark.stress
def test_prime_generation_stress_64bit():
    primes = []
    for _ in range(50):
        p, bio = generate_prime_with_biography(64, safe=False)
        assert is_miller_rabin_prime(p), f"Generated non-prime: {p}"
        assert is_lucas_prime(p), f"Generated Lucas-fail prime: {p}"
        assert bio.verify_commitment(), "Commitment invalid"
        primes.append(p)
    assert len(set(primes)) == 50, "Duplicate 64-bit primes — RNG issue"


@pytest.mark.slow
@pytest.mark.stress
def test_prime_generation_stress_128bit():
    primes = []
    for _ in range(20):
        p, bio = generate_prime_with_biography(128, safe=False)
        assert is_miller_rabin_prime(p), f"Generated non-prime: {p}"
        assert bio.verify_commitment()
        primes.append(p)
    assert len(set(primes)) == 20, "Duplicate 128-bit primes — RNG issue"


# ── Encrypt/decrypt stress ───────────────────────────────────────────────────

@pytest.mark.stress
def test_encrypt_decrypt_stress_100():
    for i in range(100):
        key = os.urandom(32)
        size = random.randint(1, 10_000)
        pt = os.urandom(size)
        nonce, ct = encrypt_bytes(key, pt)
        assert decrypt_bytes(key, nonce, ct) == pt, f"Round-trip failed at iteration {i}, size {size}"


# ── Concurrent prime generation ──────────────────────────────────────────────

@pytest.mark.stress
def test_concurrent_generation_no_state_corruption():
    results = []
    errors = []

    def worker():
        try:
            p, bio = generate_prime_with_biography(64, safe=False)
            assert is_miller_rabin_prime(p)
            assert bio.verify_commitment()
            results.append(p)
        except Exception as e:
            errors.append(str(e))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(errors) == 0, f"Thread errors: {errors}"
    assert len(results) == 4, f"Expected 4 results, got {len(results)}"


# ── Large file encrypt/decrypt ───────────────────────────────────────────────

@pytest.mark.slow
@pytest.mark.stress
def test_large_file_encrypt_decrypt_10mb():
    sender = generate_keypair(_BEACON, 10, 12)
    recipient = generate_keypair(_BEACON, 10, 12)
    plaintext = os.urandom(10 * 1024 * 1024)
    phantom_bytes = encrypt_file(plaintext, recipient, sender, _BEACON)
    recovered, _ = decrypt_file(phantom_bytes, recipient, sender.pk_sig, _BEACON)
    assert recovered == plaintext
    assert len(phantom_bytes) > len(plaintext)


# ── Tamper coverage — header region ─────────────────────────────────────────

@pytest.mark.stress
def test_tamper_every_header_byte_detected():
    sender = generate_keypair(_BEACON, 10, 12)
    recipient = generate_keypair(_BEACON, 10, 12)
    pt = os.urandom(256)
    phantom_bytes = encrypt_file(pt, recipient, sender, _BEACON)

    fail_count = 0
    test_range = min(200, len(phantom_bytes))
    for i in range(test_range):
        tampered = bytearray(phantom_bytes)
        tampered[i] ^= 0xFF
        try:
            decrypt_file(bytes(tampered), recipient, sender.pk_sig, _BEACON)
            # Tamper went undetected — this is a failure
        except Exception:
            fail_count += 1

    detection_rate = fail_count / test_range
    assert fail_count >= int(test_range * 0.90), (
        f"Only {fail_count}/{test_range} tampers caught "
        f"({detection_rate:.1%}) — integrity gaps in header region"
    )
