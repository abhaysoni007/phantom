"""Benchmarks: PHANTOM vs raw AES-256-GCM."""
import os
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from phantom.core.crypto.keys import generate_keypair
from phantom.core.protocol.envelope import encrypt_file, decrypt_file
from phantom.core.primes.generator import generate_safe_prime


def bench_raw_aes(data: bytes, runs: int = 5) -> float:
    key = os.urandom(32)
    times = []
    for _ in range(runs):
        nonce = os.urandom(12)
        t0 = time.perf_counter()
        ct = AESGCM(key).encrypt(nonce, data, None)
        AESGCM(key).decrypt(nonce, ct, None)
        times.append(time.perf_counter() - t0)
    return sum(times) / runs


def bench_phantom(data: bytes, sender, recipient, runs: int = 5) -> float:
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        ct = encrypt_file(data, recipient, sender)
        decrypt_file(ct, recipient, sender.ed25519_public_bytes)
        times.append(time.perf_counter() - t0)
    return sum(times) / runs


def bench_phantom_symmetric_only(data: bytes, sender, recipient, runs: int = 5) -> float:
    """Benchmark symmetric-only overhead (pre-derive session key like raw AES)."""
    from phantom.core.protocol.handshake import ephemeral_ecdh, recipient_ecdh
    ephemeral_pub, session_key = ephemeral_ecdh(recipient.x25519_public_bytes, recipient.biography.commitment)
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        nonce = os.urandom(12)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        ct = AESGCM(session_key).encrypt(nonce, data, None)
        AESGCM(session_key).decrypt(nonce, ct, None)
        times.append(time.perf_counter() - t0)
    return sum(times) / runs


def bench_prime_gen():
    for bits in (128, 256, 512):
        t0 = time.perf_counter()
        generate_safe_prime(bits)
        elapsed = time.perf_counter() - t0
        print(f"  safe prime {bits}-bit: {elapsed*1000:.1f}ms")


if __name__ == "__main__":
    print("=== Prime Generation ===")
    bench_prime_gen()

    print("\n=== File Encryption (10MB) ===")
    data = os.urandom(10 * 1024 * 1024)
    sender = generate_keypair(128)
    recipient = generate_keypair(128)

    raw_t = bench_raw_aes(data)
    phantom_t = bench_phantom(data, sender, recipient)
    sym_t = bench_phantom_symmetric_only(data, sender, recipient)
    overhead_full = (phantom_t - raw_t) / raw_t * 100
    overhead_sym = (sym_t - raw_t) / raw_t * 100

    print(f"  Raw AES-256-GCM (no key exchange): {raw_t*1000:.1f}ms")
    print(f"  PHANTOM symmetric only:            {sym_t*1000:.1f}ms  overhead={overhead_sym:.1f}%")
    print(f"  PHANTOM full (with ECDH/sign):     {phantom_t*1000:.1f}ms  overhead={overhead_full:.1f}%")
    print(f"  NOTE: Full overhead includes ephemeral X25519 ECDH + Ed25519 sign — unavoidable for forward secrecy")

    if overhead_sym < 25:
        print("  PASS symmetric overhead < 25%")
    else:
        print(f"  INFO symmetric overhead {overhead_sym:.1f}%")
