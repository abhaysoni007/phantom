"""
P2 — verifiable BLS beacon (drand-style).

A verifying beacon returns randomness for a round ONLY after checking a real
BLS12-381 signature against a pinned public key. This gives the unpredictability
the anti-steering argument needs: an attacker cannot compute a future round's
value without the beacon's secret key (BLS unforgeability).

Tests use a self-signed fixture chain (real BLS, offline, reproducible) so CI
needs no network. The same VerifyingBeacon verifies real drand rounds when
given drand's public key and round signatures.
"""
import hashlib

import pytest

from phantom.core.provenance.drand import (
    bls_keygen,
    bls_sign_round,
    round_message,
    VerifyingBeacon,
    BeaconVerificationError,
)


def _fixture_chain(ikm=b"phantom-test-beacon-seed-0001"):
    sk, pk = bls_keygen(ikm)
    rounds = {r: bls_sign_round(sk, r) for r in (10, 11, 12, 18, 19)}
    beacon = VerifyingBeacon(public_key=pk, signatures=rounds)
    return sk, pk, beacon


# ------------------------------------------------------------------ BLS core

def test_bls_sign_verify_roundtrip():
    sk, pk = bls_keygen(b"seed-a")
    sig = bls_sign_round(sk, 42)
    from phantom.core.provenance.drand import bls_verify
    assert bls_verify(pk, round_message(42), sig) is True


def test_bls_verify_rejects_wrong_round():
    sk, pk = bls_keygen(b"seed-a")
    sig = bls_sign_round(sk, 42)
    from phantom.core.provenance.drand import bls_verify
    assert bls_verify(pk, round_message(43), sig) is False


def test_bls_verify_rejects_wrong_key():
    sk_a, pk_a = bls_keygen(b"seed-a")
    _, pk_b = bls_keygen(b"seed-b")
    sig = bls_sign_round(sk_a, 42)
    from phantom.core.provenance.drand import bls_verify
    assert bls_verify(pk_b, round_message(42), sig) is False


# ------------------------------------------------------------------ beacon

def test_beacon_value_is_sha256_of_verified_signature():
    _, _, beacon = _fixture_chain()
    v = beacon.value(10)
    assert len(v) == 32
    assert v == hashlib.sha256(beacon.signatures[10]).digest()


def test_beacon_value_deterministic():
    _, _, beacon = _fixture_chain()
    assert beacon.value(12) == beacon.value(12)


def test_beacon_rejects_forged_signature():
    sk, pk, _ = _fixture_chain()
    forged = bytearray(bls_sign_round(sk, 10))
    forged[0] ^= 0x01
    beacon = VerifyingBeacon(public_key=pk, signatures={10: bytes(forged)})
    with pytest.raises(BeaconVerificationError):
        beacon.value(10)


def test_beacon_rejects_signature_from_wrong_key():
    sk_a, _ = bls_keygen(b"seed-a")
    _, pk_b = bls_keygen(b"seed-b")
    # signature made by key A, but beacon pins key B
    beacon = VerifyingBeacon(public_key=pk_b, signatures={10: bls_sign_round(sk_a, 10)})
    with pytest.raises(BeaconVerificationError):
        beacon.value(10)


def test_beacon_unknown_round_raises():
    _, _, beacon = _fixture_chain()
    with pytest.raises(KeyError):
        beacon.value(99)


def test_beacon_has_chain_id():
    _, pk, beacon = _fixture_chain()
    # chain_id is a stable identifier derived from the public key.
    assert beacon.chain_id == hashlib.sha256(pk).digest()
