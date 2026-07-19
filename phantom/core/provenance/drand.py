"""
Verifiable BLS12-381 randomness beacon (drand-compatible interface).

Randomness for a round is accepted only after its BLS signature verifies against
a pinned public key, so a round's value is unpredictable before publication
(BLS unforgeability). This provides the real anti-steering guarantee the
FixtureBeacon could only stub.

Uses the G2Basic ciphersuite (public key in G1, signature in G2), matching
drand's default "pedersen-bls" chain family. BLS is provided by py_ecc; if
absent the module still imports but verification raises (graceful fallback,
mirroring the PQC layer).
"""
import hashlib

try:
    from py_ecc.bls import G2Basic as _BLS
    BLS_AVAILABLE = True
except Exception:  # pragma: no cover - environment without py_ecc
    _BLS = None
    BLS_AVAILABLE = False


class BeaconVerificationError(Exception):
    pass


def _require_bls():
    if not BLS_AVAILABLE:
        raise BeaconVerificationError(
            "BLS backend unavailable — install py_ecc for beacon verification"
        )


def round_message(round: int) -> bytes:
    """Message signed for a beacon round (unchained drand style)."""
    return hashlib.sha256(round.to_bytes(8, "big")).digest()


def bls_keygen(ikm: bytes):
    """Deterministic BLS keypair from seed material. Returns (sk:int, pk:bytes)."""
    _require_bls()
    sk = _BLS.KeyGen(hashlib.sha256(ikm).digest())
    return sk, _BLS.SkToPk(sk)


def bls_sign_round(sk: int, round: int) -> bytes:
    _require_bls()
    return _BLS.Sign(sk, round_message(round))


def bls_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    _require_bls()
    try:
        return bool(_BLS.Verify(public_key, message, signature))
    except Exception:
        return False


class VerifyingBeacon:
    """Beacon that returns randomness only for BLS-verified round signatures.

    Interface matches FixtureBeacon: `.chain_id` and `.value(round)`. Signatures
    are supplied out of band (fetched from a drand HTTP endpoint or pinned as
    offline fixtures) and cached in `signatures`.
    """

    def __init__(self, public_key: bytes, signatures: dict | None = None):
        self.public_key = public_key
        self.signatures = dict(signatures or {})
        self.chain_id = hashlib.sha256(public_key).digest()
        self._verified: dict[int, bytes] = {}   # round -> randomness (post-verify)

    def add_round(self, round: int, signature: bytes) -> None:
        self.signatures[round] = signature
        self._verified.pop(round, None)

    def value(self, round: int) -> bytes:
        # A round's BLS signature is verified once; the resulting randomness is
        # cached (a pairing check is expensive and the result is immutable).
        cached = self._verified.get(round)
        if cached is not None:
            return cached
        sig = self.signatures[round]  # KeyError if the round was never supplied
        if not bls_verify(self.public_key, round_message(round), sig):
            raise BeaconVerificationError(
                f"BLS verification failed for round {round}"
            )
        randomness = hashlib.sha256(sig).digest()
        self._verified[round] = randomness
        return randomness
