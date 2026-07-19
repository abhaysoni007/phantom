"""
Append-only, monotonic commit-registration log with grinding-budget accounting.

Ordering (post-hoc-E): the log stamps each commit with its own monotone current
round and signs the receipt; once the clock passes r_d it can never issue a
receipt with reg_round < r_d, so a retroactive attacker cannot backdate.

Grinding budget (corrected Theorem 2): an attacker's steering budget is the
NUMBER N of commitments it registers under one identity within the window, not
the round-window length. Each registration is authenticated to a registrant
identity (the registrant signs its request); the log counts registrations per
identity per window, a per-identity cap N_MAX bounds targeted grinding, and —
because the log is append-only — even Sybil mass-grinding is publicly countable.
Grinding stops being invisible; it becomes an auditable public record.

v1 scope: single signed, append-only, monotone log. Distributed gossip and
Merkle inclusion proofs are future work.
"""
import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# Per-identity registration cap within a transcript's window. Bounds the
# steering advantage to N_MAX * |S| / |K| (vs the base rate |S|/|K|).
N_MAX = 4


class RegistrationRejected(Exception):
    pass


@dataclass
class Receipt:
    commit: bytes
    reg_round: int
    seq: int
    registrant: bytes   # registrant Ed25519 public key (raw, 32 bytes)
    sig: bytes          # log's signature over the receipt


def _request_message(commit: bytes) -> bytes:
    return hashlib.sha256(b"PHANTOM/v3/reg-request" + commit).digest()


def _receipt_message(commit: bytes, reg_round: int, seq: int, registrant: bytes) -> bytes:
    return hashlib.sha256(
        b"PHANTOM/v3/reglog"
        + commit
        + reg_round.to_bytes(8, "big")
        + seq.to_bytes(8, "big")
        + registrant
    ).digest()


def registration_request(registrant_sk: Ed25519PrivateKey, commit: bytes) -> bytes:
    """A registrant authorizes registering `commit` by signing the request."""
    return registrant_sk.sign(_request_message(commit))


class RegistrationLog:
    def __init__(self, signing_key: Ed25519PrivateKey | None = None):
        self._sk = signing_key or Ed25519PrivateKey.generate()
        self.public_key = self._sk.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self._clock = 0
        self._entries: list[tuple[int, bytes, int, bytes]] = []
        self._by_identity: dict[bytes, list[int]] = {}

    def advance_to(self, round: int) -> None:
        if round > self._clock:
            self._clock = round

    def register(self, commit: bytes, registrant: bytes, registrant_sig: bytes) -> Receipt:
        try:
            Ed25519PublicKey.from_public_bytes(registrant).verify(
                registrant_sig, _request_message(commit)
            )
        except Exception as exc:
            raise RegistrationRejected("invalid registrant signature") from exc
        seq = len(self._entries)
        reg_round = self._clock
        self._entries.append((seq, commit, reg_round, registrant))
        self._by_identity.setdefault(registrant, []).append(reg_round)
        sig = self._sk.sign(_receipt_message(commit, reg_round, seq, registrant))
        return Receipt(commit=commit, reg_round=reg_round, seq=seq, registrant=registrant, sig=sig)

    def count_in_window(self, registrant: bytes, r_lo: int, r_hi: int) -> int:
        """Registrations by `registrant` with reg_round in [r_lo, r_hi)."""
        return sum(1 for r in self._by_identity.get(registrant, []) if r_lo <= r < r_hi)


def verify_receipt(log_pubkey: bytes, receipt: Receipt) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(log_pubkey).verify(
            receipt.sig,
            _receipt_message(receipt.commit, receipt.reg_round, receipt.seq, receipt.registrant),
        )
        return True
    except Exception:
        return False


def verify_registration(
    log_pubkey: bytes,
    receipt: Receipt,
    transcript,
    registration_count: int,
    n_max: int = N_MAX,
) -> bool:
    """Accept iff the receipt is valid, covers this commit, proves commit-before-
    derive ordering (reg_round < r_d), and the registrant's grinding count for
    the window is within n_max.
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
    if registration_count > n_max:
        raise RegistrationRejected(
            f"registrant made {registration_count} > N_MAX={n_max} registrations "
            f"in the window — grinding budget exceeded (see append-only log)"
        )
    return True
