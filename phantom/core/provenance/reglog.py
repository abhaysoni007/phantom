"""
Append-only, monotonic commit-registration log.

Supplies the ordering half of anti-steering: the beacon proves E was fixed
after r_c (unpredictability), the log proves E was fixed before r_d (a receipt
whose registration round is < r_d). The log stamps each commit with its own
current monotonic round and signs the receipt; it can never issue a receipt for
a past round once its clock has advanced, so a retroactive/post-hoc attacker
cannot manufacture reg_round < r_d after r_d has passed.

v1 scope: a single signed, append-only, monotonic log. Distributed gossip and
Merkle inclusion proofs are future work (Direction C transparency log).
"""
import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class RegistrationRejected(Exception):
    pass


@dataclass
class Receipt:
    commit: bytes
    reg_round: int
    seq: int
    sig: bytes


def _receipt_message(commit: bytes, reg_round: int, seq: int) -> bytes:
    return hashlib.sha256(
        b"PHANTOM/v3/reglog"
        + commit
        + reg_round.to_bytes(8, "big")
        + seq.to_bytes(8, "big")
    ).digest()


class RegistrationLog:
    def __init__(self, signing_key: Ed25519PrivateKey | None = None):
        self._sk = signing_key or Ed25519PrivateKey.generate()
        self.public_key = self._sk.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self._clock = 0
        self._entries: list[tuple[int, bytes, int]] = []   # append-only (seq, commit, round)

    def advance_to(self, round: int) -> None:
        """Advance the log clock. Monotonic — never moves backwards."""
        if round > self._clock:
            self._clock = round

    def register(self, commit: bytes) -> Receipt:
        seq = len(self._entries)
        reg_round = self._clock
        self._entries.append((seq, commit, reg_round))
        sig = self._sk.sign(_receipt_message(commit, reg_round, seq))
        return Receipt(commit=commit, reg_round=reg_round, seq=seq, sig=sig)


def verify_receipt(log_pubkey: bytes, receipt: Receipt) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(log_pubkey).verify(
            receipt.sig,
            _receipt_message(receipt.commit, receipt.reg_round, receipt.seq),
        )
        return True
    except Exception:
        return False


def verify_registration(log_pubkey: bytes, receipt: Receipt, transcript) -> bool:
    """Accept iff the receipt is valid, covers this commit, and proves the
    commit was registered before the derive round (reg_round < r_d).
    """
    if receipt.commit != transcript.commit:
        raise RegistrationRejected("receipt does not cover this transcript's commit")
    if not verify_receipt(log_pubkey, receipt):
        raise RegistrationRejected("invalid registration-log signature")
    if not receipt.reg_round < transcript.r_d:
        raise RegistrationRejected(
            f"commit registered at round {receipt.reg_round} >= derive round "
            f"{transcript.r_d} — ordering not proven (possible post-hoc steering)"
        )
    return True
