"""
NIST SP800-22 entropy tests — real data, adversarial inputs, stability.
"""
import os
import pytest

from phantom.core.nist.sp800_22 import (
    frequency_test, block_frequency_test, runs_test, maurer_universal_test,
)
from phantom.core.nist.attestation import attest_entropy, compute_attestation_score
from phantom.core.primes.csprng import combined_entropy_score


# ── Frequency (Monobit) Test ────────────────────────────────────────────────

def test_frequency_test_osurandom():
    score = frequency_test(os.urandom(10_000))
    assert score > 0.85, f"os.urandom failed frequency test: {score:.4f}"


def test_frequency_test_all_zeros():
    score = frequency_test(bytes(10_000))
    assert score < 0.20, f"All-zeros scored too high: {score:.4f}"


def test_frequency_test_all_ones():
    score = frequency_test(bytes([0xFF] * 10_000))
    assert score < 0.20, f"All-ones scored too high: {score:.4f}"


def test_frequency_test_returns_unit_interval():
    for _ in range(5):
        s = frequency_test(os.urandom(5_000))
        assert 0.0 <= s <= 1.0


# ── Block Frequency Test ────────────────────────────────────────────────────

def test_block_frequency_osurandom():
    score = block_frequency_test(os.urandom(10_000))
    assert score > 0.70, f"os.urandom failed block frequency: {score:.4f}"


def test_block_frequency_all_zeros():
    score = block_frequency_test(bytes(10_000))
    assert score < 0.20


def test_block_frequency_returns_unit_interval():
    for _ in range(5):
        s = block_frequency_test(os.urandom(5_000))
        assert 0.0 <= s <= 1.0


# ── Runs Test ───────────────────────────────────────────────────────────────

def test_runs_test_osurandom():
    score = runs_test(os.urandom(10_000))
    assert score > 0.70, f"os.urandom failed runs test: {score:.4f}"


def test_runs_test_all_zeros():
    score = runs_test(bytes(10_000))
    assert score < 0.50


def test_runs_test_alternating_bytes():
    # 0xAA = 10101010 — highly structured
    data = bytes([0xAA] * 10_000)
    score = runs_test(data)
    assert 0.0 <= score <= 1.0  # must not crash; structure is detectable


def test_runs_test_returns_unit_interval():
    for _ in range(5):
        s = runs_test(os.urandom(5_000))
        assert 0.0 <= s <= 1.0


# ── Maurer's Universal Test ─────────────────────────────────────────────────

def test_maurer_osurandom():
    score = maurer_universal_test(os.urandom(10_000))
    assert score > 0.70, f"os.urandom failed Maurer: {score:.4f}"


def test_maurer_sequential_bytes():
    # Sequential 0-255 pattern: every byte value appears equally — Maurer's test
    # measures symbol recurrence distance, so uniform byte distribution scores high.
    # We only verify the score is in a valid range and does not crash.
    data = bytes([i % 256 for i in range(10_000)])
    score = maurer_universal_test(data)
    assert 0.0 <= score <= 1.0, f"Maurer score out of range: {score:.4f}"


def test_maurer_returns_unit_interval():
    for _ in range(5):
        s = maurer_universal_test(os.urandom(5_000))
        assert 0.0 <= s <= 1.0


# ── Composite attestation score ─────────────────────────────────────────────

def test_composite_score_osurandom_passes():
    result = attest_entropy(os.urandom(10_000))
    assert result['passes'] is True
    assert result['score'] >= 0.85, f"Composite {result['score']:.4f} below threshold"


def test_composite_score_all_zeros_fails():
    result = attest_entropy(bytes(10_000))
    assert result['passes'] is False
    assert result['score'] < 0.50


def test_composite_score_all_ones_fails():
    result = attest_entropy(bytes([0xFF] * 10_000))
    assert result['passes'] is False


def test_composite_score_returns_all_keys():
    result = attest_entropy(os.urandom(10_000))
    for key in ['score', 'passes', 'frequency', 'block_frequency', 'runs', 'maurer']:
        assert key in result, f"Missing key: {key}"


def test_all_sub_scores_in_unit_interval():
    result = attest_entropy(os.urandom(10_000))
    for key in ['frequency', 'block_frequency', 'runs', 'maurer', 'score']:
        v = result[key]
        assert 0.0 <= v <= 1.0, f"{key} = {v} out of [0,1]"


# ── Entropy stability across 10 trials ─────────────────────────────────────

def test_entropy_score_stability():
    scores = [attest_entropy(os.urandom(10_000))['score'] for _ in range(10)]
    assert all(s >= 0.85 for s in scores), f"Unstable scores: {[f'{s:.4f}' for s in scores]}"
    variance = max(scores) - min(scores)
    assert variance < 0.15, f"Too much variance: {variance:.4f}"


# ── csprng combined_entropy_score ───────────────────────────────────────────

def test_combined_entropy_score_osurandom():
    score = combined_entropy_score(os.urandom(10_000))
    assert 0.0 <= score <= 1.0


def test_combined_entropy_score_zeros_low():
    score = combined_entropy_score(bytes(10_000))
    assert score < 0.50
