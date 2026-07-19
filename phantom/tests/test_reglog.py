"""
Commit-registration log — closes the post-hoc-E gap.

The beacon proves E was fixed after r_c; it does NOT prove E was fixed before
r_d. A retroactive attacker can pick both rounds in the past and grind with b_rd
in hand. The registration log fixes ordering: it stamps a commit with its OWN
monotonic current round, and a transcript is accepted only if its receipt's
registration round is < r_d. Once the log's clock passes r_d, no receipt with
reg_round < r_d can ever be issued — so the commit provably preceded b_rd.

v1 is a signed, append-only, monotonic log. Gossip / Merkle-audit = future work.
"""
import pytest

from phantom.core.provenance.reglog import (
    RegistrationLog,
    verify_receipt,
    verify_registration,
    RegistrationRejected,
)
from phantom.core.provenance.beacon import FixtureBeacon
from phantom.core.provenance.transcript import build_keypair_transcript

BEACON = FixtureBeacon(chain_id=b"phantom-reglog")


def test_register_stamps_current_clock():
    log = RegistrationLog()
    log.advance_to(11)
    r = log.register(b"\xaa" * 32)
    assert r.reg_round == 11


def test_receipt_verifies_under_log_key():
    log = RegistrationLog()
    r = log.register(b"\xaa" * 32)
    assert verify_receipt(log.public_key, r) is True


def test_receipt_tamper_fails():
    log = RegistrationLog()
    r = log.register(b"\xaa" * 32)
    r.reg_round += 5  # forge a later/earlier round
    assert verify_receipt(log.public_key, r) is False


def test_receipt_from_wrong_log_key_fails():
    log_a = RegistrationLog()
    log_b = RegistrationLog()
    r = log_a.register(b"\xaa" * 32)
    assert verify_receipt(log_b.public_key, r) is False


def test_clock_is_monotonic():
    log = RegistrationLog()
    log.advance_to(20)
    log.advance_to(5)          # cannot go backwards
    assert log.register(b"\x00" * 32).reg_round == 20


# ---------------------------------------------------------------- ordering

def test_honest_registration_accepted():
    log = RegistrationLog()
    _, t = build_keypair_transcript(BEACON, r_c=10, r_d=12)
    log.advance_to(10)                     # register while r_d=12 is still future
    receipt = log.register(t.commit)
    assert verify_registration(log.public_key, receipt, t) is True


def test_posthoc_registration_rejected():
    # Attacker who already knows b_rd tries to register: the log clock has
    # advanced past r_d, so reg_round >= r_d and the ordering check rejects.
    log = RegistrationLog()
    _, t = build_keypair_transcript(BEACON, r_c=10, r_d=12)
    log.advance_to(12)                     # r_d already reached
    receipt = log.register(t.commit)
    with pytest.raises(RegistrationRejected):
        verify_registration(log.public_key, receipt, t)


def test_receipt_for_wrong_commit_rejected():
    log = RegistrationLog()
    _, t = build_keypair_transcript(BEACON, r_c=10, r_d=12)
    log.advance_to(10)
    receipt = log.register(b"\x11" * 32)   # receipt for a different commit
    with pytest.raises(RegistrationRejected):
        verify_registration(log.public_key, receipt, t)
