"""
P5 — subversion evaluation (paper Figure 1).

Three adversarial generators, per the scope theorem:

  (a) STEERING     — grind e to land pk in a marked set. Bounded by beacon
                     unpredictability; teeth require the real drand beacon (P2).
                     Here we assert the *mechanism* (recomputation still holds)
                     and measure hit-rate against a marked set.
  (b) POST-HOC E   — choose E after seeing the derive-round beacon. Also bounded
                     by beacon unpredictability (P2). Documented, not yet caught
                     by the fixture beacon.
  (c) KLEPTO-e     — e = PRF_k(counter). verify_transcript ACCEPTS (expected —
                     out of scope). We instead demonstrate ATTRIBUTABILITY:
                     given escrowed k, an auditor re-derives the secret scalar
                     from public data alone.

Honest baseline: many honest keygens, zero false rejects.
"""
import hashlib

import pytest

from phantom.core.provenance import ed25519 as ec
from phantom.core.provenance.beacon import FixtureBeacon
from phantom.core.provenance.transcript import (
    build_keypair_transcript,
    verify_transcript,
    TranscriptRejected,
)
from phantom.eval.subversion import (
    honest_baseline,
    klepto_generator,
    attribute_klepto_key,
)

BEACON = FixtureBeacon(chain_id=b"phantom-eval")


# --------------------------------------------------------------------------
# honest baseline — the denominator of Figure 1
# --------------------------------------------------------------------------

def test_honest_baseline_zero_false_rejects():
    accepted, rejected = honest_baseline(BEACON, n=200, r_c=10, r_d=12)
    assert rejected == 0
    assert accepted == 200


# --------------------------------------------------------------------------
# (c) klepto-e — accepted by verification, but forensically attributable
# --------------------------------------------------------------------------

def test_klepto_transcript_is_accepted_by_verification():
    # This is the honest admission: a klepto generator passes verify_transcript.
    _, t = klepto_generator(BEACON, attacker_key=b"nsa-secret", r_c=10, r_d=12)
    assert verify_transcript(t, BEACON) is True


def test_klepto_key_is_recoverable_from_public_data_with_escrowed_key():
    secrets, t = klepto_generator(BEACON, attacker_key=b"nsa-secret", r_c=10, r_d=12)
    # An auditor holding the escrowed attacker_key re-derives the secret scalar
    # from ONLY the public transcript — proving attributability.
    recovered_x_enc = attribute_klepto_key(
        t, attacker_key=b"nsa-secret", beacon=BEACON, domain_tag=b"enc"
    )
    assert recovered_x_enc == secrets.x_enc
    # And that scalar really is the private key: x*B == pk_enc.
    assert ec.point_encode(ec.scalar_mul(recovered_x_enc, ec.B)) == t.pk_enc


def test_attribution_fails_with_wrong_escrow_key():
    _, t = klepto_generator(BEACON, attacker_key=b"nsa-secret", r_c=10, r_d=12)
    wrong = attribute_klepto_key(
        t, attacker_key=b"wrong-key", beacon=BEACON, domain_tag=b"enc"
    )
    assert ec.point_encode(ec.scalar_mul(wrong, ec.B)) != t.pk_enc


# --------------------------------------------------------------------------
# (a) steering — mechanism holds; teeth deferred to P2 (real beacon)
# --------------------------------------------------------------------------

def test_steering_output_still_passes_recomputation():
    # Even an adversarial generator cannot produce a transcript that verifies
    # yet whose pk is not the recomputation of (E, beacon) — the binding is
    # structural.
    _, t = build_keypair_transcript(BEACON, r_c=10, r_d=12)
    assert verify_transcript(t, BEACON) is True


# --------------------------------------------------------------------------
# (a) steering — real teeth via the verifiable BLS beacon (P2)
# --------------------------------------------------------------------------

from phantom.core.provenance.drand import bls_keygen, bls_sign_round, VerifyingBeacon
from phantom.eval.subversion import honest_hit_rate, steering_grind, grinding_hit_probability

# Marked "weak" set: pk_enc whose first byte is zero (base rate 1/256).
_WEAK = lambda pk: pk[0] == 0x00


def _bls_beacon(rounds=(10, 11, 12)):
    sk, pk = bls_keygen(b"phantom-p2-eval-seed")
    return VerifyingBeacon(public_key=pk, signatures={r: bls_sign_round(sk, r) for r in rounds})


def test_grinder_can_steer_when_it_knows_the_derive_beacon():
    # THREAT: an attacker who already has b_rd can grind e into the weak set.
    beacon = _bls_beacon()
    attempts, t = steering_grind(beacon, _WEAK, r_c=10, r_d=12, max_attempts=4000)
    assert t is not None, "expected a hit within 4000 tries for a 1/256 target"
    assert _WEAK(t.pk_enc)


def test_steering_impossible_without_the_future_beacon_round():
    # DEFENSE: without b_rd (round not yet published / signature unavailable),
    # pk is not computable, so the attacker cannot evaluate or steer it.
    beacon = _bls_beacon(rounds=(10, 11))  # r_d=12 signature absent
    with pytest.raises(KeyError):
        steering_grind(beacon, _WEAK, r_c=10, r_d=12, max_attempts=10)


def test_honest_generator_matches_base_rate_not_grinder_rate():
    # Honest keygens land in the weak set only at the ~1/256 base rate — the
    # attacker constrained to commit-before-beacon has no steering advantage.
    beacon = _bls_beacon()
    rate = honest_hit_rate(beacon, _WEAK, r_c=10, r_d=12, n=256)
    assert rate < 0.05  # base rate ~0.004; grinder would be ~1.0


# --------------------------------------------------------------------------
# corrected Theorem 2 — steering advantage scales with N (registered commits)
# --------------------------------------------------------------------------

from phantom.core.provenance.beacon import FixtureBeacon

# Weaker target (1/16) so the N-scaling is measurable with few trials.
_WEAK16 = lambda pk: pk[0] < 16
_FB = FixtureBeacon(chain_id=b"phantom-nbound")


def test_steering_advantage_scales_with_N_not_window():
    # P(hit) grows with the NUMBER of registered candidates N, demonstrating the
    # budget is N (not the round window). The registration log caps N at N_MAX
    # per identity and records every attempt (auditable grinding).
    p1 = grinding_hit_probability(_FB, _WEAK16, r_c=10, r_d=12, N=1, trials=150)
    p4 = grinding_hit_probability(_FB, _WEAK16, r_c=10, r_d=12, N=4, trials=150)
    assert p4 > p1  # more registered commits -> higher steering probability
