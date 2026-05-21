"""NIST SP800-22 statistical tests for entropy quality."""
import math


def frequency_test(data: bytes) -> float:
    n = len(data) * 8
    if n == 0: return 0.0
    ones = sum(bin(b).count("1") for b in data)
    return 1.0 - 2.0 * abs(ones / n - 0.5)


def block_frequency_test(data: bytes, block_size: int = 128) -> float:
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    n = len(bits)
    if n < block_size: return 0.0
    num_blocks = n // block_size
    scores = []
    for i in range(num_blocks):
        block = bits[i*block_size:(i+1)*block_size]
        ratio = sum(block) / block_size
        scores.append(1.0 - 2.0 * abs(ratio - 0.5))
    return sum(scores) / len(scores)


def runs_test(data: bytes) -> float:
    n = len(data) * 8
    if n < 8: return 0.0
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    runs = 1 + sum(1 for i in range(1, n) if bits[i] != bits[i-1])
    expected = n / 2
    return max(0.0, 1.0 - abs(runs - expected) / expected)


def maurer_universal_test(data: bytes, block_size: int = 8, init_blocks: int = 256) -> float:
    """Maurer's universal statistical test — simplified."""
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    n = len(bits)
    total_blocks = n // block_size
    if total_blocks <= init_blocks + 2:
        return 0.0

    def block_val(start):
        v = 0
        for bit in bits[start:start+block_size]:
            v = (v << 1) | bit
        return v

    table = {}
    for i in range(init_blocks):
        table[block_val(i * block_size)] = i

    total = 0.0
    q = total_blocks - init_blocks
    for i in range(init_blocks, total_blocks):
        v = block_val(i * block_size)
        dist = i - table.get(v, 0)
        if dist > 0:
            total += math.log2(dist)
        table[v] = i

    fn = total / q
    expected = sum(1/(2**k) * math.log2(k) for k in range(1, 2**block_size + 1)) if block_size <= 8 else 7.1836656
    score = min(1.0, fn / (expected if expected > 0 else 1.0))
    return max(0.0, score)
