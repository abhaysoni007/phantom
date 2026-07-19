import os
import pytest
from phantom.core.crypto.keys import generate_keypair
from phantom.core.protocol.envelope import encrypt_file, decrypt_file, MAGIC
from phantom.core.protocol.verify import verify_biography, BiographyRejected
from phantom.core.protocol.keygraph import sign_successor, verify_ancestry, build_chain, verify_chain
from phantom.core.crypto.encrypt import AuthenticationError
from phantom.core.primes.biography import PrimeBiography


def make_kp():
    return generate_keypair(128)


# Envelope
def test_encrypt_decrypt_roundtrip():
    sender, recipient = make_kp(), make_kp()
    pt = b"Hello World"
    ct = encrypt_file(pt, recipient, sender)
    recovered, _ = decrypt_file(ct, recipient, sender.ed25519_public_bytes)
    assert recovered == pt

def test_magic_bytes():
    sender, recipient = make_kp(), make_kp()
    ct = encrypt_file(b"test", recipient, sender)
    assert ct[:4] == MAGIC

def test_tamper_ciphertext_detected():
    sender, recipient = make_kp(), make_kp()
    ct = bytearray(encrypt_file(b"Hello World", recipient, sender))
    ct[100] ^= 0xFF
    with pytest.raises((AuthenticationError, ValueError, Exception)):
        decrypt_file(bytes(ct), recipient, sender.ed25519_public_bytes)

def test_wrong_recipient_key():
    sender, recipient, other = make_kp(), make_kp(), make_kp()
    ct = encrypt_file(b"secret", recipient, sender)
    with pytest.raises(Exception):
        decrypt_file(ct, other, sender.ed25519_public_bytes)

def test_1mb_roundtrip():
    sender, recipient = make_kp(), make_kp()
    data = os.urandom(1024 * 1024)
    ct = encrypt_file(data, recipient, sender)
    recovered, _ = decrypt_file(ct, recipient, sender.ed25519_public_bytes)
    assert recovered == data

# Biography verify
def test_biography_reject_bad_commitment():
    kp = make_kp()
    bio = kp.biography
    bio.candidates_rejected = 9999  # tamper
    with pytest.raises(BiographyRejected):
        verify_biography(bio, strict=False)

def test_biography_reject_low_score():
    kp = make_kp()
    bio = kp.biography
    bio.entropy_nist_score = 0.01
    bio.commitment = bio.compute_commitment()
    with pytest.raises(BiographyRejected):
        verify_biography(bio, strict=False)

# Keygraph
def test_keygraph_sign_verify():
    parent, child = make_kp(), make_kp()
    sig = sign_successor(parent, child)
    assert verify_ancestry(parent.ed25519_public_bytes, child, sig)

def test_keygraph_forged_sig_fails():
    parent, child, other = make_kp(), make_kp(), make_kp()
    forged_sig = sign_successor(other, child)
    assert not verify_ancestry(parent.ed25519_public_bytes, child, forged_sig)

def test_keygraph_chain():
    keys = [make_kp() for _ in range(3)]
    sigs = build_chain(keys)
    assert verify_chain(keys, sigs)

def test_keygraph_chain_tampered():
    keys = [make_kp() for _ in range(3)]
    sigs = build_chain(keys)
    bad_sigs = list(sigs)
    bad_sigs[0] = bytes(64)
    assert not verify_chain(keys, bad_sigs)
