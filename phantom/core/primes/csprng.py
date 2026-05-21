import os
import math


def get_random_bytes(n: int) -> bytes:
    return os.urandom(n)


def get_random_bits(bit_length: int, force_top_bit: bool = False) -> int:
    byte_len = (bit_length + 7) // 8
    raw = os.urandom(byte_len)
    n = int.from_bytes(raw, "big") & ((1 << bit_length) - 1)
    if force_top_bit:
        n |= 1 << (bit_length - 1)
    return n


def nist_frequency_score(data: bytes) -> float:
    """Score based on bit balance. 1.0 = perfect 50/50, 0.0 = all-zeros/all-ones."""
    n = len(data) * 8
    if n == 0:
        return 0.0
    ones = sum(bin(b).count("1") for b in data)
    ratio = ones / n
    return 1.0 - 2.0 * abs(ratio - 0.5)


def nist_runs_score(data: bytes) -> float:
    """Score based on run balance. 1.0 = ideal run count, 0.0 = single run."""
    n = len(data) * 8
    if n < 8:
        return 0.0
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    runs = 1 + sum(1 for i in range(1, n) if bits[i] != bits[i - 1])
    expected = n / 2
    score = 1.0 - abs(runs - expected) / expected
    return max(0.0, score)


def combined_entropy_score(data: bytes) -> float:
    window = 1000
    scores = []
    for start in range(0, len(data) - window + 1, window):
        chunk = data[start:start + window]
        scores.append(0.5 * nist_frequency_score(chunk) + 0.5 * nist_runs_score(chunk))
    return sum(scores) / len(scores) if scores else 0.0
