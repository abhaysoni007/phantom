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


# ------------------------------------------------------------------ real drand

import json
import os
import socket

_FIXTURE = json.load(
    open(os.path.join(os.path.dirname(__file__), "fixtures", "drand_default.json"))
)


def _no_network():
    try:
        socket.create_connection(("api.drand.sh", 443), timeout=5).close()
        return False
    except OSError:
        return True


def test_real_drand_round_verifies_offline():
    # Verifies REAL League-of-Entropy signatures from committed fixtures — no
    # network. Proves the beacon is genuine drand, not a stub.
    from phantom.core.provenance.drand import DrandBeacon

    pk = bytes.fromhex(_FIXTURE["public_key"])
    beacon = DrandBeacon(public_key=pk)
    for r in _FIXTURE["rounds"]:
        beacon.add_round(
            r["round"], bytes.fromhex(r["signature"]), bytes.fromhex(r["previous_signature"])
        )
    first = _FIXTURE["rounds"][0]
    assert beacon.value(first["round"]) == bytes.fromhex(first["randomness"])


def test_real_drand_forged_signature_rejected():
    from phantom.core.provenance.drand import DrandBeacon, BeaconVerificationError

    r = _FIXTURE["rounds"][0]
    forged = bytearray(bytes.fromhex(r["signature"]))
    forged[10] ^= 0x01
    beacon = DrandBeacon(public_key=bytes.fromhex(_FIXTURE["public_key"]))
    beacon.add_round(r["round"], bytes(forged), bytes.fromhex(r["previous_signature"]))
    with pytest.raises(BeaconVerificationError):
        beacon.value(r["round"])


def test_drand_default_pubkey_is_pinned():
    from phantom.core.provenance.drand import DRAND_DEFAULT_PUBKEY

    assert DRAND_DEFAULT_PUBKEY.hex() == _FIXTURE["public_key"]


@pytest.mark.skipif("_no_network()")
def test_live_drand_fetch_and_verify():
    from phantom.core.provenance.drand import DrandClient

    beacon = DrandClient().into_beacon([_FIXTURE["rounds"][0]["round"]])
    assert beacon.value(_FIXTURE["rounds"][0]["round"]) == bytes.fromhex(
        _FIXTURE["rounds"][0]["randomness"]
    )
