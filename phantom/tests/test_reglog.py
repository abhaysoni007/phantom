"""
Commit-registration log — ordering AND grinding-budget accounting.

Two properties:
  * ORDERING (post-hoc-E): a receipt's registration round must be < r_d, and the
    log's monotone clock cannot issue a past round after it has advanced.
  * GRINDING BUDGET (the corrected Theorem 2): the adversary's budget is the
    NUMBER of commitments N it registers under an identity within the window,
    NOT the window length. The log binds each registration to a registrant
    identity, counts them, and a per-identity cap N_MAX bounds targeted
    grinding; every attempt is a public append-only entry (auditable grinding).
"""
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from phantom.core.provenance.reglog import (
    RegistrationLog,
    verify_receipt,
    verify_registration,
    RegistrationRejected,
    registration_request,
    N_MAX,
)
from phantom.core.provenance.beacon import FixtureBeacon
from phantom.core.provenance.transcript import build_keypair_transcript

BEACON = FixtureBeacon(chain_id=b"phantom-reglog")


def _registrant():
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return sk, pub


def _register(log, commit, sk, pub):
    return log.register(commit, pub, registration_request(sk, commit))


def test_register_stamps_current_clock():
    log = RegistrationLog()
    sk, pub = _registrant()
    log.advance_to(11)
    r = _register(log, b"\xaa" * 32, sk, pub)
    assert r.reg_round == 11


def test_receipt_verifies_under_log_key():
    log = RegistrationLog()
    sk, pub = _registrant()
    r = _register(log, b"\xaa" * 32, sk, pub)
    assert verify_receipt(log.public_key, r) is True


def test_receipt_tamper_fails():
    log = RegistrationLog()
    sk, pub = _registrant()
    r = _register(log, b"\xaa" * 32, sk, pub)
    r.reg_round += 5
    assert verify_receipt(log.public_key, r) is False


def test_register_rejects_forged_registrant_signature():
    log = RegistrationLog()
    _, pub = _registrant()
    with pytest.raises(RegistrationRejected):
        log.register(b"\xaa" * 32, pub, b"\x00" * 64)   # not a real registrant sig


def test_clock_is_monotonic():
    log = RegistrationLog()
    sk, pub = _registrant()
    log.advance_to(20)
    log.advance_to(5)
    assert _register(log, b"\x00" * 32, sk, pub).reg_round == 20


# ---------------------------------------------------------------- ordering

def test_honest_registration_accepted():
    log = RegistrationLog()
    sk, pub = _registrant()
    _, t = build_keypair_transcript(BEACON, r_c=10, r_d=12)
    log.advance_to(10)
    receipt = _register(log, t.commit, sk, pub)
    count = log.count_in_window(pub, t.r_c, t.r_d)
    assert verify_registration(log.public_key, receipt, t, count) is True


def test_posthoc_registration_rejected():
    log = RegistrationLog()
    sk, pub = _registrant()
    _, t = build_keypair_transcript(BEACON, r_c=10, r_d=12)
    log.advance_to(12)                       # r_d already reached
    receipt = _register(log, t.commit, sk, pub)
    count = log.count_in_window(pub, t.r_c, t.r_d)
    with pytest.raises(RegistrationRejected):
        verify_registration(log.public_key, receipt, t, count)


# ---------------------------------------------------------------- grinding cap

def test_grinding_count_is_tracked_per_identity():
    log = RegistrationLog()
    sk, pub = _registrant()
    log.advance_to(10)
    for i in range(5):
        _register(log, bytes([i]) * 32, sk, pub)
    assert log.count_in_window(pub, 10, 12) == 5


def test_grinding_over_N_MAX_is_rejected():
    log = RegistrationLog()
    sk, pub = _registrant()
    _, t = build_keypair_transcript(BEACON, r_c=10, r_d=12)
    log.advance_to(10)
    receipt = _register(log, t.commit, sk, pub)
    # simulate the identity having registered more than N_MAX commits this window
    over = N_MAX + 1
    with pytest.raises(RegistrationRejected, match="grinding"):
        verify_registration(log.public_key, receipt, t, over)


def test_within_N_MAX_accepted():
    log = RegistrationLog()
    sk, pub = _registrant()
    _, t = build_keypair_transcript(BEACON, r_c=10, r_d=12)
    log.advance_to(10)
    receipt = _register(log, t.commit, sk, pub)
    assert verify_registration(log.public_key, receipt, t, N_MAX) is True


def test_receipt_for_wrong_commit_rejected():
    log = RegistrationLog()
    sk, pub = _registrant()
    _, t = build_keypair_transcript(BEACON, r_c=10, r_d=12)
    log.advance_to(10)
    receipt = _register(log, b"\x11" * 32, sk, pub)
    with pytest.raises(RegistrationRejected):
        verify_registration(log.public_key, receipt, t, 1)
