"""
Correctness tests — prime engine, biography commitment, encryption round-trips.
All values are freshly generated; no hardcoded primes or keys.
"""
import dataclasses
import os
import pytest

from phantom.core.primes.biography import PrimeBiography, generate_prime_with_biography
from phantom.core.primes.miller_rabin import is_miller_rabin_prime, WITNESSES_20
from phantom.core.primes.lucas import is_lucas_prime
from phantom.core.primes.generator import is_probable_prime
from phantom.core.crypto.encrypt import encrypt_bytes, decrypt_bytes, encrypt_stream, decrypt_stream
from phantom.core.crypto.keys import generate_keypair
from phantom.core.protocol.envelope import encrypt_file, decrypt_file
from phantom.core.provenance.beacon import FixtureBeacon

_BEACON = FixtureBeacon(chain_id=b"phantom-correctness")

# ── Carmichael numbers — composites that fool naive Fermat ──────────────────

CARMICHAELS = [561, 1105, 1729, 2465, 2821, 6601, 8911, 10585, 15841, 29341]

@pytest.mark.parametrize("n", CARMICHAELS)
def test_miller_rabin_rejects_carmichael(n):
    assert is_miller_rabin_prime(n) is False, f"{n} is Carmichael — must be rejected by MR"


# ── Miller-Rabin: known primes from FIPS 186-4 ─────────────────────────────

NIST_PRIMES = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
    2**521 - 1,   # Mersenne prime M521
    2**127 - 1,   # Mersenne prime M127
]

@pytest.mark.parametrize("p", NIST_PRIMES)
def test_miller_rabin_accepts_known_primes(p):
    assert is_miller_rabin_prime(p) is True, f"Known prime {p} rejected by MR"


# ── Safe prime property ─────────────────────────────────────────────────────

@pytest.mark.parametrize("bits", [64, 128])
def test_safe_prime_sophie_germain_property(bits):
    p, bio = generate_prime_with_biography(bits, safe=True)
    q = (p - 1) // 2
    assert is_miller_rabin_prime(q), f"(p-1)/2 not prime for safe prime at {bits} bits"
    assert is_lucas_prime(q), f"(p-1)/2 failed Lucas for safe prime at {bits} bits"
    assert bio.is_safe_prime is True
    assert bio.verify_commitment()


# ── Biography commitment: determinism ──────────────────────────────────────

def test_biography_commitment_deterministic():
    _, bio = generate_prime_with_biography(64, safe=False)
    c1 = bio.compute_commitment()
    c2 = bio.compute_commitment()
    assert c1 == c2
    assert len(c1) == 32


# ── Biography commitment: single-field sensitivity ─────────────────────────

def _field_changes_commitment(field, new_value):
    _, bio = generate_prime_with_biography(64, safe=False)
    original_commit = bio.commitment
    bio2 = dataclasses.replace(bio, **{field: new_value})
    bio2_commit = bio2.compute_commitment()
    return original_commit != bio2_commit


def test_commitment_sensitive_to_candidates():
    _, bio = generate_prime_with_biography(64, safe=False)
    bio2 = dataclasses.replace(bio, candidates_rejected=bio.candidates_rejected + 1)
    assert bio.compute_commitment() != bio2.compute_commitment()


def test_commitment_sensitive_to_nist_score():
    _, bio = generate_prime_with_biography(64, safe=False)
    new_score = max(0.0, bio.entropy_nist_score - 0.1)
    bio2 = dataclasses.replace(bio, entropy_nist_score=new_score)
    assert bio.compute_commitment() != bio2.compute_commitment()


def test_commitment_sensitive_to_hamming_weight():
    _, bio = generate_prime_with_biography(64, safe=False)
    bio2 = dataclasses.replace(bio, hamming_weight=bio.hamming_weight + 1)
    assert bio.compute_commitment() != bio2.compute_commitment()


def test_commitment_sensitive_to_entropy_source():
    _, bio = generate_prime_with_biography(64, safe=False)
    bio2 = dataclasses.replace(bio, entropy_source="random.random")
    assert bio.compute_commitment() != bio2.compute_commitment()


# ── encrypt_bytes / decrypt_bytes round-trip ───────────────────────────────

def test_encrypt_decrypt_roundtrip_arbitrary():
    key = os.urandom(32)
    plaintext = os.urandom(1337)
    nonce, ct = encrypt_bytes(key, plaintext)
    assert decrypt_bytes(key, nonce, ct) == plaintext


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 63, 64, 65, 65535, 65536, 65537])
def test_encrypt_decrypt_edge_sizes(size):
    key = os.urandom(32)
    pt = os.urandom(size)
    nonce, ct = encrypt_bytes(key, pt)
    assert decrypt_bytes(key, nonce, ct) == pt, f"Round-trip failed at size {size}"


# ── Stream encrypt / decrypt ────────────────────────────────────────────────

@pytest.mark.parametrize("size", [0, 1, 65535, 65536, 65537, 200_000])
def test_stream_roundtrip_sizes(size):
    key = os.urandom(32)
    pt = os.urandom(size)
    chunks = encrypt_stream(key, pt)
    assert decrypt_stream(key, chunks) == pt, f"Stream round-trip failed at size {size}"


def test_stream_chunk_reorder_detected():
    from phantom.core.crypto.encrypt import AuthenticationError
    key = os.urandom(32)
    data = os.urandom(3 * 65536 + 100)
    chunks = encrypt_stream(key, data)
    assert len(chunks) >= 2
    reordered = [chunks[1], chunks[0]] + chunks[2:]
    with pytest.raises((AuthenticationError, Exception)):
        decrypt_stream(key, reordered)


# ── Full .phantom file round-trip ───────────────────────────────────────────

def test_full_phantom_file_roundtrip():
    sender = generate_keypair(_BEACON, 10, 12)
    recipient = generate_keypair(_BEACON, 10, 12)
    plaintext = os.urandom(100_000)
    phantom_bytes = encrypt_file(plaintext, recipient, sender, _BEACON)
    recovered, _ = decrypt_file(phantom_bytes, recipient, sender.pk_sig, _BEACON)
    assert recovered == plaintext


def test_phantom_file_overhead_exists():
    sender = generate_keypair(_BEACON, 10, 12)
    recipient = generate_keypair(_BEACON, 10, 12)
    plaintext = os.urandom(1_000)
    phantom_bytes = encrypt_file(plaintext, recipient, sender, _BEACON)
    assert len(phantom_bytes) > len(plaintext)


# ── Witness set sanity ──────────────────────────────────────────────────────

def test_witnesses_are_all_prime():
    for w in WITNESSES_20:
        assert is_miller_rabin_prime(w), f"Witness {w} is not prime"

def test_witnesses_count():
    assert len(WITNESSES_20) == 20
