"""
P1/P3 — generation-binding transcript (the object that replaces PrimeBiography).

A transcript records the public derivation evidence for a keypair:
    suite_id, chain_id, r_c, r_d, commit, E_enc, E_sig, pk_enc, pk_sig
Its SHA3-256 hash is the live HKDF salt. verify_transcript recomputes the
public keys from (E, beacon) and enforces the grinding window.
"""
import pytest

from phantom.core.provenance import ed25519 as ec
from phantom.core.provenance.beacon import FixtureBeacon, Q_MAX
from phantom.core.provenance.transcript import (
    build_keypair_transcript,
    transcript_hash,
    verify_transcript,
    Transcript,
    TranscriptRejected,
)

_BEACON = FixtureBeacon(chain_id=b"phantom-test-chain")


def _honest():
    return build_keypair_transcript(_BEACON, r_c=100, r_d=104)


def test_verify_accepts_honest_transcript():
    _, t = _honest()
    assert verify_transcript(t, _BEACON) is True


def test_transcript_hash_is_32_bytes_sha3():
    _, t = _honest()
    assert len(transcript_hash(t)) == 32


def test_transcript_hash_deterministic():
    _, t = _honest()
    assert transcript_hash(t) == transcript_hash(t)


def test_secrets_derive_the_public_keys():
    secrets, t = _honest()
    assert ec.point_encode(ec.scalar_mul(secrets.x_enc, ec.B)) == t.pk_enc
    assert ec.point_encode(ec.scalar_mul(secrets.x_sig, ec.B)) == t.pk_sig


# ------------------------------------------------------------------ policy

def test_window_wider_than_qmax_is_rejected():
    _, t = build_keypair_transcript(_BEACON, r_c=100, r_d=100 + Q_MAX + 1)
    with pytest.raises(TranscriptRejected):
        verify_transcript(t, _BEACON)


def test_reversed_window_is_rejected():
    _, t = _honest()
    bad = Transcript(**{**t.__dict__, "r_d": t.r_c - 1})
    with pytest.raises(TranscriptRejected):
        verify_transcript(bad, _BEACON)


# ------------------------------------------------------------------ binding

def test_tampered_pk_enc_is_rejected():
    secrets, t = _honest()
    other = ec.point_encode(ec.scalar_mul(999, ec.B))
    bad = Transcript(**{**t.__dict__, "pk_enc": other})
    with pytest.raises(TranscriptRejected):
        verify_transcript(bad, _BEACON)


def test_tampered_E_enc_breaks_recomputation():
    _, t = _honest()
    other_E = ec.point_encode(ec.scalar_mul(12345, ec.B))
    bad = Transcript(**{**t.__dict__, "E_enc": other_E})
    with pytest.raises(TranscriptRejected):
        verify_transcript(bad, _BEACON)


def test_tampered_commit_is_rejected():
    _, t = _honest()
    bad = Transcript(**{**t.__dict__, "commit": b"\x00" * 32})
    with pytest.raises(TranscriptRejected):
        verify_transcript(bad, _BEACON)


def test_small_order_E_is_rejected():
    _, t = _honest()
    bad = Transcript(**{**t.__dict__, "E_enc": ec.point_encode(ec.IDENTITY)})
    with pytest.raises(TranscriptRejected):
        verify_transcript(bad, _BEACON)
