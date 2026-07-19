"""
Public randomness beacon abstraction.

v1 ships a deterministic FixtureBeacon so the whole protocol is testable
offline. A drand-backed beacon (League of Entropy, BLS-verifiable) implements
the same interface in P2 and provides the unpredictability the anti-steering
argument requires — the fixture provides ordering/binding structure only.

A beacon exposes:
    .chain_id : bytes                  identifies the beacon chain
    .value(round: int) -> bytes        the (verified) randomness for a round
"""
import hashlib

# Maximum commit->derive window, in beacon rounds. Bounds an attacker's grinding
# budget. Transcripts with r_d - r_c > Q_MAX are rejected.
Q_MAX = 8


class FixtureBeacon:
    """Deterministic offline beacon for tests and air-gapped v1 demos.

    NOT unpredictable — do not use for real anti-steering guarantees. Its only
    job is to exercise commit/derive binding and window enforcement.
    """

    def __init__(self, chain_id: bytes = b"phantom-fixture"):
        self.chain_id = chain_id

    def value(self, round: int) -> bytes:
        return hashlib.sha256(
            b"FIXTURE-BEACON" + self.chain_id + round.to_bytes(8, "big")
        ).digest()
