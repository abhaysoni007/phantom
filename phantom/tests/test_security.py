"""
Security tests — tamper detection, nonce uniqueness, KDF binding,
forward secrecy, biography forgery rejection.
Zero tolerance: every test must fail on any weakness.
"""
import dataclasses
import os
import pytest

from phantom.core.crypto.encrypt import encrypt_bytes, decrypt_bytes, AuthenticationError
from phantom.core.crypto.keys import generate_keypair
from phantom.core.crypto.kdf import derive_key
from phantom.core.primes.biography import PrimeBiography, generate_prime_with_biography
from phantom.core.primes.miller_rabin import WITNESSES_20
from phantom.core.protocol.envelope import encrypt_file, decrypt_file
from phantom.core.protocol.verify import verify_biography, BiographyRejected
from phantom.core.protocol.keygraph import sign_successor, verify_ancestry


# ── AES-256-GCM ciphertext integrity ────────────────────────────────────────

@pytest.mark.security
def test_ciphertext_bitflip_detected():
    key = os.urandom(32)
    nonce, ct = encrypt_bytes(key, b"sensitive payload" * 20)
    for i in range(min(50, len(ct))):
        tampered = bytearray(ct)
        tampered[i] ^= 0x01
        with pytest.raises((AuthenticationError, Exception)):
            decrypt_bytes(key, nonce, bytes(tampered))


@pytest.mark.security
def test_nonce_reuse_never_occurs():
    key = os.urandom(32)
    pt = b"same plaintext" * 10
    nonces = [encrypt_bytes(key, pt)[0] for _ in range(100)]
    assert len(set(nonces)) == 100, f"Nonce reuse detected — {100 - len(set(nonces))} collisions"


@pytest.mark.security
def test_wrong_key_decryption_fails():
    key1 = os.urandom(32)
    key2 = os.urandom(32)
    assert key1 != key2
    nonce, ct = encrypt_bytes(key1, b"secret" * 50)
    with pytest.raises((AuthenticationError, Exception)):
        decrypt_bytes(key2, nonce, ct)


@pytest.mark.security
def test_truncated_ciphertext_fails():
    key = os.urandom(32)
    nonce, ct = encrypt_bytes(key, b"payload" * 100)
    with pytest.raises(Exception):
        decrypt_bytes(key, nonce, ct[:-1])


# ── .phantom file biography commitment integrity ────────────────────────────

@pytest.mark.security
def test_biography_commitment_forgery_rejected():
    sender = generate_keypair(128)
    recipient = generate_keypair(128)
    phantom_bytes = bytearray(encrypt_file(os.urandom(1000), recipient, sender))
    # Bio commitment at offset: MAGIC(4) + version+flags(4) + ephemeral_pub(32) = 40
    phantom_bytes[40] ^= 0xFF
    with pytest.raises(Exception):
        decrypt_file(bytes(phantom_bytes), recipient, sender.ed25519_public_bytes)


@pytest.mark.security
def test_magic_bytes_tamper_rejected():
    sender = generate_keypair(128)
    recipient = generate_keypair(128)
    phantom_bytes = bytearray(encrypt_file(os.urandom(100), recipient, sender))
    phantom_bytes[0] = 0x00
    with pytest.raises((ValueError, Exception)):
        decrypt_file(bytes(phantom_bytes), recipient, sender.ed25519_public_bytes)


@pytest.mark.security
def test_signature_tamper_rejected():
    sender = generate_keypair(128)
    recipient = generate_keypair(128)
    phantom_bytes = bytearray(encrypt_file(os.urandom(100), recipient, sender))
    for i in range(1, 65):
        phantom_bytes[-i] ^= 0xAA
    with pytest.raises(Exception):
        decrypt_file(bytes(phantom_bytes), recipient, sender.ed25519_public_bytes)


@pytest.mark.security
def test_ephemeral_pubkey_tamper_rejected():
    sender = generate_keypair(128)
    recipient = generate_keypair(128)
    phantom_bytes = bytearray(encrypt_file(os.urandom(100), recipient, sender))
    # Ephemeral pubkey at offset 8, 32 bytes
    for i in range(8, 40):
        phantom_bytes[i] ^= 0xFF
    with pytest.raises(Exception):
        decrypt_file(bytes(phantom_bytes), recipient, sender.ed25519_public_bytes)


# ── Biography gating ─────────────────────────────────────────────────────────

@pytest.mark.security
def test_weak_nist_score_rejected_strict():
    _, bio = generate_prime_with_biography(64, safe=False)
    bio2 = dataclasses.replace(bio, entropy_nist_score=0.30)
    bio2 = dataclasses.replace(bio2, commitment=bio2.compute_commitment())
    with pytest.raises(BiographyRejected):
        verify_biography(bio2, strict=True)


@pytest.mark.security
def test_weak_nist_score_rejected_lenient():
    _, bio = generate_prime_with_biography(64, safe=False)
    bio2 = dataclasses.replace(bio, entropy_nist_score=0.20)
    bio2 = dataclasses.replace(bio2, commitment=bio2.compute_commitment())
    with pytest.raises(BiographyRejected):
        verify_biography(bio2, strict=False)


@pytest.mark.security
def test_wrong_entropy_source_rejected():
    _, bio = generate_prime_with_biography(64, safe=False)
    bio2 = dataclasses.replace(bio, entropy_source="random.random")
    bio2 = dataclasses.replace(bio2, commitment=bio2.compute_commitment())
    with pytest.raises(BiographyRejected):
        verify_biography(bio2, strict=True)


@pytest.mark.security
def test_tampered_commitment_rejected_by_verify():
    _, bio = generate_prime_with_biography(64, safe=False)
    bio2 = dataclasses.replace(bio, commitment=b'\x00' * 32)
    with pytest.raises(BiographyRejected):
        verify_biography(bio2, strict=False)


@pytest.mark.security
def test_good_biography_passes_verify():
    _, bio = generate_prime_with_biography(64, safe=False)
    # Must not raise
    score = verify_biography(bio, strict=False)
    assert 0.0 <= score <= 1.0


# ── KDF biography binding ───────────────────────────────────────────────────

@pytest.mark.security
def test_session_key_bound_to_biography_commitment():
    shared = os.urandom(32)
    commitment1 = os.urandom(32)
    commitment2 = os.urandom(32)
    assert commitment1 != commitment2
    key1 = derive_key(shared, commitment1)
    key2 = derive_key(shared, commitment2)
    assert key1 != key2, "KDF must produce different keys for different biography commitments"


@pytest.mark.security
def test_kdf_output_is_32_bytes():
    key = derive_key(os.urandom(32), os.urandom(32))
    assert len(key) == 32


@pytest.mark.security
def test_kdf_same_inputs_deterministic():
    shared = os.urandom(32)
    commit = os.urandom(32)
    assert derive_key(shared, commit) == derive_key(shared, commit)


# ── Forward secrecy — ephemeral key uniqueness ──────────────────────────────

@pytest.mark.security
def test_forward_secrecy_ephemeral_keys_unique():
    sender = generate_keypair(128)
    recipient = generate_keypair(128)
    pt = os.urandom(100)
    p1 = encrypt_file(pt, recipient, sender)
    p2 = encrypt_file(pt, recipient, sender)
    ephem1 = p1[8:40]   # ephemeral pubkey at offset 8, 32 bytes
    ephem2 = p2[8:40]
    assert ephem1 != ephem2, "Ephemeral keys must differ across encryptions (forward secrecy)"


# ── Keygraph ancestry forgery ───────────────────────────────────────────────

@pytest.mark.security
def test_keygraph_forgery_rejected():
    kp1 = generate_keypair(64)
    kp2 = generate_keypair(64)
    kp3 = generate_keypair(64)
    sig = sign_successor(kp1, kp2)
    assert verify_ancestry(kp1.ed25519_public_bytes, kp3, sig) is False


@pytest.mark.security
def test_keygraph_wrong_parent_rejected():
    kp1 = generate_keypair(64)
    kp2 = generate_keypair(64)
    kp3 = generate_keypair(64)
    sig = sign_successor(kp1, kp2)
    assert verify_ancestry(kp3.ed25519_public_bytes, kp2, sig) is False


@pytest.mark.security
def test_keygraph_valid_chain_passes():
    parent = generate_keypair(64)
    child = generate_keypair(64)
    sig = sign_successor(parent, child)
    assert verify_ancestry(parent.ed25519_public_bytes, child, sig) is True


# ── Wrong-recipient decryption ───────────────────────────────────────────────

@pytest.mark.security
def test_wrong_recipient_cannot_decrypt():
    sender = generate_keypair(128)
    recipient = generate_keypair(128)
    other = generate_keypair(128)
    ct = encrypt_file(os.urandom(200), recipient, sender)
    with pytest.raises(Exception):
        decrypt_file(ct, other, sender.ed25519_public_bytes)


@pytest.mark.security
def test_wrong_sender_pubkey_fails_signature():
    sender = generate_keypair(128)
    recipient = generate_keypair(128)
    impersonator = generate_keypair(128)
    ct = encrypt_file(os.urandom(200), recipient, sender)
    with pytest.raises(Exception):
        decrypt_file(ct, recipient, impersonator.ed25519_public_bytes)
