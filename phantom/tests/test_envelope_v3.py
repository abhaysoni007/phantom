"""
P3 — end-to-end v3 envelope: generation-bound encrypt/decrypt + gating.
"""
import pytest

from phantom.core.crypto.keys import PhantomKeyPair, generate_keypair
from phantom.core.provenance.beacon import FixtureBeacon
from phantom.core.protocol.envelope import encrypt_file, decrypt_file, NotRecipientError
from phantom.core.provenance.transcript import Transcript, TranscriptRejected

BEACON = FixtureBeacon(chain_id=b"phantom-test-chain")


def _kp():
    return generate_keypair(BEACON, r_c=10, r_d=12)


def test_roundtrip_recovers_plaintext():
    alice, bob = _kp(), _kp()
    blob = encrypt_file(b"secret payload", bob, alice, BEACON, original_filename="x.txt")
    pt, fname = decrypt_file(blob, bob, alice.pk_sig, BEACON)
    assert pt == b"secret payload"
    assert fname == "x.txt"


def test_wrong_recipient_rejected():
    alice, bob, eve = _kp(), _kp(), _kp()
    blob = encrypt_file(b"secret", bob, alice, BEACON)
    with pytest.raises(NotRecipientError):
        decrypt_file(blob, eve, alice.pk_sig, BEACON)


def test_wrong_sender_identity_rejected():
    alice, bob, mallory = _kp(), _kp(), _kp()
    blob = encrypt_file(b"secret", bob, alice, BEACON)
    with pytest.raises(ValueError):
        decrypt_file(blob, bob, mallory.pk_sig, BEACON)


def test_ciphertext_tamper_detected():
    alice, bob = _kp(), _kp()
    blob = bytearray(encrypt_file(b"secret payload here", bob, alice, BEACON))
    blob[100] ^= 0x01
    with pytest.raises(Exception):
        decrypt_file(bytes(blob), bob, alice.pk_sig, BEACON)


def test_keypair_serialize_roundtrip():
    kp = _kp()
    blob = kp.serialize(passphrase="correct horse battery")
    restored = PhantomKeyPair.deserialize(blob, passphrase="correct horse battery")
    assert restored.pk_enc == kp.pk_enc
    assert restored.pk_sig == kp.pk_sig
    assert restored.x_enc == kp.x_enc
    assert restored.transcript_hash == kp.transcript_hash


def test_encrypt_refuses_subverted_recipient_transcript():
    # Sender-side gating: a recipient key whose transcript fails recomputation
    # must be refused at encryption time (not silently encrypted-to).
    alice, bob = _kp(), _kp()
    forged = Transcript(**{**bob.transcript.__dict__, "pk_enc": alice.transcript.pk_enc})
    bob.transcript = forged
    with pytest.raises(TranscriptRejected):
        encrypt_file(b"secret", bob, alice, BEACON)
