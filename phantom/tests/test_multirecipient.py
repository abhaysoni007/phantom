import os
import pytest
from phantom.core.crypto.keys import generate_keypair
from phantom.core.protocol.multirecipient import encrypt_multi, decrypt_multi, NotARecipientError


def _recipients(kps):
    return [(kp.x25519_public_bytes, kp.biography.commitment) for kp in kps]


def test_single_recipient_roundtrip():
    kp = generate_keypair(64)
    pt = os.urandom(500)
    env = encrypt_multi(pt, _recipients([kp]), kp.ed25519_private)
    assert decrypt_multi(env, kp.x25519_private, kp.biography) == pt


def test_multi_recipient_all_can_decrypt():
    pt = os.urandom(1000)
    kp1, kp2, kp3 = generate_keypair(64), generate_keypair(64), generate_keypair(64)
    env = encrypt_multi(pt, _recipients([kp1, kp2, kp3]), kp1.ed25519_private)
    assert decrypt_multi(env, kp1.x25519_private, kp1.biography) == pt
    assert decrypt_multi(env, kp2.x25519_private, kp2.biography) == pt
    assert decrypt_multi(env, kp3.x25519_private, kp3.biography) == pt


def test_non_recipient_cannot_decrypt():
    pt = os.urandom(100)
    kp1, kp2, outsider = generate_keypair(64), generate_keypair(64), generate_keypair(64)
    env = encrypt_multi(pt, _recipients([kp1, kp2]), kp1.ed25519_private)
    with pytest.raises(NotARecipientError):
        decrypt_multi(env, outsider.x25519_private, outsider.biography)


def test_payload_encrypted_once():
    kps = [generate_keypair(64) for _ in range(5)]
    pt = os.urandom(10000)
    e1 = encrypt_multi(pt, _recipients(kps[:1]), kps[0].ed25519_private)
    e5 = encrypt_multi(pt, _recipients(kps), kps[0].ed25519_private)
    overhead = len(e5) - len(e1)
    # Each extra recipient adds ~200B header, not another copy of the 10KB payload
    assert overhead < 4 * 300, f"Payload duplicated: overhead={overhead}"


def test_tampered_payload_rejected():
    kp = generate_keypair(64)
    pt = b"secret"
    env = bytearray(encrypt_multi(pt, _recipients([kp]), kp.ed25519_private))
    env[-100] ^= 0xFF
    with pytest.raises(Exception):
        decrypt_multi(bytes(env), kp.x25519_private, kp.biography)


def test_tampered_header_rejected():
    kp1, kp2 = generate_keypair(64), generate_keypair(64)
    pt = b"secret data"
    env = bytearray(encrypt_multi(pt, _recipients([kp1, kp2]), kp1.ed25519_private))
    # Flip a byte in the middle of the envelope (in a header)
    env[50] ^= 0xFF
    with pytest.raises(Exception):
        decrypt_multi(bytes(env), kp1.x25519_private, kp1.biography)


def test_bio_commitment_aad_enforced():
    kp = generate_keypair(64)
    pt = b"aad test"
    env = encrypt_multi(pt, _recipients([kp]), kp.ed25519_private)
    # Use wrong biography (different commitment)
    kp2 = generate_keypair(64)
    with pytest.raises(NotARecipientError):
        decrypt_multi(env, kp.x25519_private, kp2.biography)


def test_empty_recipients_rejected():
    kp = generate_keypair(64)
    with pytest.raises((ValueError, Exception)):
        encrypt_multi(b"test", [], kp.ed25519_private)
