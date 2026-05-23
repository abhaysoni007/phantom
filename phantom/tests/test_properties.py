"""
Property-based tests using Hypothesis.
All invariants must hold for arbitrary inputs.
"""
import os
import pytest
from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st

from phantom.core.crypto.encrypt import encrypt_bytes, decrypt_bytes, encrypt_stream, decrypt_stream
from phantom.core.crypto.kdf import derive_key
from phantom.core.primes.csprng import get_random_bits, combined_entropy_score
from phantom.core.nist.sp800_22 import frequency_test, runs_test


# ── Encrypt/decrypt arbitrary bytes ─────────────────────────────────────────

@given(st.binary(min_size=0, max_size=100_000))
@settings(max_examples=200, suppress_health_check=[HealthCheck.too_slow])
def test_encrypt_decrypt_arbitrary_bytes(plaintext):
    key = os.urandom(32)
    nonce, ct = encrypt_bytes(key, plaintext)
    assert decrypt_bytes(key, nonce, ct) == plaintext


# ── Stream encrypt/decrypt arbitrary bytes ───────────────────────────────────

@given(st.binary(min_size=1, max_size=50_000))
@settings(max_examples=50, suppress_health_check=[HealthCheck.too_slow])
def test_stream_encrypt_decrypt_roundtrip(plaintext):
    key = os.urandom(32)
    chunks = encrypt_stream(key, plaintext)
    assert decrypt_stream(key, chunks) == plaintext


# ── NIST score always in [0,1] ───────────────────────────────────────────────

@given(st.integers(min_value=0, max_value=255).map(lambda x: bytes([x]) * 1000))
@settings(max_examples=200)
def test_nist_frequency_score_range(data):
    score = frequency_test(data)
    assert 0.0 <= score <= 1.0, f"frequency_test out of range: {score}"


@given(st.integers(min_value=0, max_value=255).map(lambda x: bytes([x]) * 1000))
@settings(max_examples=200)
def test_nist_runs_score_range(data):
    score = runs_test(data)
    assert 0.0 <= score <= 1.0, f"runs_test out of range: {score}"


@given(st.binary(min_size=100, max_size=5_000))
@settings(max_examples=100)
def test_combined_entropy_score_range(data):
    score = combined_entropy_score(data)
    assert 0.0 <= score <= 1.0, f"combined_entropy_score out of range: {score}"


# ── Random BigInt bit-length constraint ─────────────────────────────────────

@given(st.integers(min_value=1, max_value=2048))
@settings(max_examples=200)
def test_random_bigint_bit_length(n):
    val = get_random_bits(n)
    assert val >= 0
    assert val.bit_length() <= n


# ── KDF output length always 32 bytes ───────────────────────────────────────

@given(st.binary(min_size=32, max_size=32))
@settings(max_examples=200)
def test_derive_key_output_length(salt):
    shared = os.urandom(32)
    key = derive_key(shared, salt)
    assert len(key) == 32


# ── KDF determinism ─────────────────────────────────────────────────────────

@given(st.binary(min_size=1, max_size=64), st.binary(min_size=32, max_size=32))
@settings(max_examples=100)
def test_derive_key_deterministic(shared, salt):
    assert derive_key(shared, salt) == derive_key(shared, salt)


# ── Encryption produces different ciphertext each time (nonce randomness) ───

@given(st.binary(min_size=1, max_size=1_000))
@settings(max_examples=50)
def test_encrypt_produces_fresh_ciphertext(plaintext):
    key = os.urandom(32)
    nonce1, ct1 = encrypt_bytes(key, plaintext)
    nonce2, ct2 = encrypt_bytes(key, plaintext)
    assert nonce1 != nonce2, "Same nonce used twice"
    assert ct1 != ct2, "Same ciphertext produced (nonce reuse)"
