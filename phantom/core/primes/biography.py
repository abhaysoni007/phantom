import time
from dataclasses import dataclass
from typing import List
import msgpack
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

from phantom.core.primes.csprng import get_random_bytes, combined_entropy_score, get_random_bits
from phantom.core.primes.miller_rabin import is_miller_rabin_prime, WITNESSES_20
from phantom.core.primes.lucas import is_lucas_prime
from phantom.core.primes.aks import aks_fast_path
from phantom.core.primes.generator import is_probable_prime


def _sha3_256(data: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA3_256(), backend=default_backend())
    h.update(data)
    return h.finalize()


@dataclass
class PrimeBiography:
    candidates_rejected: int
    entropy_source: str
    entropy_nist_score: float
    hamming_weight: int
    is_safe_prime: bool
    miller_rabin_witnesses: List[int]
    lucas_passed: bool
    aks_passed: bool
    fermat_passed: bool
    generation_time_ms: float
    commitment: bytes

    def _canonical_bytes(self) -> bytes:
        return msgpack.packb({
            "candidates_rejected": self.candidates_rejected,
            "entropy_source": self.entropy_source,
            "entropy_nist_score": round(self.entropy_nist_score, 10),
            "hamming_weight": self.hamming_weight,
            "is_safe_prime": self.is_safe_prime,
            "miller_rabin_witnesses": sorted(self.miller_rabin_witnesses),
            "lucas_passed": self.lucas_passed,
            "aks_passed": self.aks_passed,
            "fermat_passed": self.fermat_passed,
            "generation_time_ms": round(self.generation_time_ms, 6),
        }, use_bin_type=True)

    def compute_commitment(self) -> bytes:
        return _sha3_256(self._canonical_bytes())

    def verify_commitment(self) -> bool:
        return self.commitment == self.compute_commitment()

    def serialize(self) -> bytes:
        return msgpack.packb({
            "candidates_rejected": self.candidates_rejected,
            "entropy_source": self.entropy_source,
            "entropy_nist_score": self.entropy_nist_score,
            "hamming_weight": self.hamming_weight,
            "is_safe_prime": self.is_safe_prime,
            "miller_rabin_witnesses": self.miller_rabin_witnesses,
            "lucas_passed": self.lucas_passed,
            "aks_passed": self.aks_passed,
            "fermat_passed": self.fermat_passed,
            "generation_time_ms": self.generation_time_ms,
            "commitment": self.commitment,
        }, use_bin_type=True)

    @classmethod
    def deserialize(cls, data: bytes) -> "PrimeBiography":
        p = msgpack.unpackb(data, raw=False)
        return cls(**p)


def _fermat(n: int) -> bool:
    return n >= 2 and pow(2, n - 1, n) == 1


def generate_prime_with_biography(bit_length: int, safe: bool = True) -> tuple:
    nist_score = combined_entropy_score(get_random_bytes(2000))
    rejected = 0
    t0 = time.monotonic()
    while True:
        if safe:
            q = get_random_bits(bit_length - 1, force_top_bit=True) | 1
            if not is_probable_prime(q):
                rejected += 1
                continue
            candidate = 2 * q + 1
            if candidate.bit_length() != bit_length or not is_probable_prime(candidate):
                rejected += 1
                continue
            is_sp = True
        else:
            candidate = get_random_bits(bit_length, force_top_bit=True) | 1
            if not is_probable_prime(candidate):
                rejected += 1
                continue
            is_sp = False

        aks_r = aks_fast_path(candidate)
        bio = PrimeBiography(
            candidates_rejected=rejected,
            entropy_source="os.urandom",
            entropy_nist_score=nist_score,
            hamming_weight=bin(candidate).count("1"),
            is_safe_prime=is_sp,
            miller_rabin_witnesses=list(WITNESSES_20),
            lucas_passed=is_lucas_prime(candidate),
            aks_passed=aks_r is True,
            fermat_passed=_fermat(candidate),
            generation_time_ms=(time.monotonic() - t0) * 1000,
            commitment=b"",
        )
        bio.commitment = bio.compute_commitment()
        return candidate, bio
