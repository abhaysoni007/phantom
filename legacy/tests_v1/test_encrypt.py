import os
import pytest
from phantom.core.crypto.encrypt import encrypt_bytes, decrypt_bytes, encrypt_stream, decrypt_stream, AuthenticationError, CHUNK_SIZE
from phantom.core.crypto.keys import generate_keypair, PhantomKeyPair
from phantom.core.crypto.kdf import derive_key
from phantom.core.crypto.signatures import sign, verify


KEY = os.urandom(32)

# encrypt/decrypt
def test_roundtrip():
    pt = b"Hello World"
    nonce, ct = encrypt_bytes(KEY, pt)
    assert decrypt_bytes(KEY, nonce, ct) == pt

def test_tamper_ciphertext():
    nonce, ct = encrypt_bytes(KEY, b"Hello World")
    tampered = ct[:-1] + bytes([ct[-1] ^ 0xFF])
    with pytest.raises(AuthenticationError):
        decrypt_bytes(KEY, nonce, tampered)

def test_tamper_nonce():
    nonce, ct = encrypt_bytes(KEY, b"Hello World")
    bad_nonce = bytes([nonce[0] ^ 0x01]) + nonce[1:]
    with pytest.raises(AuthenticationError):
        decrypt_bytes(KEY, bad_nonce, ct)

def test_stream_roundtrip():
    data = os.urandom(200_000)
    chunks = encrypt_stream(KEY, data)
    assert decrypt_stream(KEY, chunks) == data

def test_stream_empty():
    chunks = encrypt_stream(KEY, b"")
    assert decrypt_stream(KEY, chunks) == b""

# KDF
def test_kdf_deterministic():
    k1 = derive_key(b"secret", b"salt")
    k2 = derive_key(b"secret", b"salt")
    assert k1 == k2 and len(k1) == 32

def test_kdf_different_salts():
    k1 = derive_key(b"secret", b"salt1")
    k2 = derive_key(b"secret", b"salt2")
    assert k1 != k2

# Keypair
def test_keypair_generate():
    kp = generate_keypair(128)
    assert len(kp.x25519_public_bytes) == 32
    assert len(kp.ed25519_public_bytes) == 32
    assert kp.biography.verify_commitment()

def test_keypair_serialize_roundtrip():
    kp = generate_keypair(128)
    kp2 = PhantomKeyPair.deserialize(kp.serialize(passphrase="testpassword123"), passphrase="testpassword123")
    assert kp2.x25519_public_bytes == kp.x25519_public_bytes
    assert kp2.ed25519_public_bytes == kp.ed25519_public_bytes
    assert kp2.biography.commitment == kp.biography.commitment

# Signatures
def test_sign_verify():
    kp = generate_keypair(128)
    msg = b"test message"
    sig = sign(kp.ed25519_private, msg)
    assert verify(kp.ed25519_private.public_key(), msg, sig)

def test_verify_wrong_key():
    kp1 = generate_keypair(128)
    kp2 = generate_keypair(128)
    sig = sign(kp1.ed25519_private, b"msg")
    assert not verify(kp2.ed25519_private.public_key(), b"msg", sig)

def test_verify_tampered_msg():
    kp = generate_keypair(128)
    sig = sign(kp.ed25519_private, b"msg")
    assert not verify(kp.ed25519_private.public_key(), b"tampered", sig)

def test_chunk_reorder_detected():
    key = os.urandom(32)
    data = os.urandom(CHUNK_SIZE * 3)
    chunks = encrypt_stream(key, data)
    chunks[0], chunks[1] = chunks[1], chunks[0]
    with pytest.raises(AuthenticationError):
        decrypt_stream(key, chunks)

def test_chunk_truncation_detected():
    key = os.urandom(32)
    data = os.urandom(CHUNK_SIZE * 3)
    chunks = encrypt_stream(key, data)
    with pytest.raises(AuthenticationError):
        decrypt_stream(key, chunks[:2])

def test_chunk_duplication_detected():
    key = os.urandom(32)
    data = os.urandom(CHUNK_SIZE * 2)
    chunks = encrypt_stream(key, data)
    with pytest.raises(AuthenticationError):
        decrypt_stream(key, [chunks[0], chunks[0], chunks[1]])

# Biography-linked KDF
def test_biography_tamper_changes_derived_key():
    kp = generate_keypair(128)
    shared = os.urandom(32)
    k1 = derive_key(shared, kp.biography.commitment)
    # tamper biography commitment
    fake_commitment = bytes([b ^ 0xFF for b in kp.biography.commitment])
    k2 = derive_key(shared, fake_commitment)
    assert k1 != k2


def test_serialize_no_passphrase_raises():
    from phantom.core.crypto.keys import generate_keypair
    kp = generate_keypair(64)
    with pytest.raises(ValueError, match="Passphrase required"):
        kp.serialize(passphrase=None)

def test_serialize_short_passphrase_raises():
    from phantom.core.crypto.keys import generate_keypair
    kp = generate_keypair(64)
    with pytest.raises(ValueError, match="at least 8"):
        kp.serialize(passphrase="short")

def test_serialize_exactly_8_chars_succeeds():
    from phantom.core.crypto.keys import generate_keypair
    kp = generate_keypair(64)
    # Exactly 8 chars is the minimum — must succeed
    data = kp.serialize(passphrase="12345678")
    assert data[:4] == b"\x50\x4B\x45\x4E"  # PKEN magic

def test_serialize_valid_passphrase_succeeds():
    from phantom.core.crypto.keys import generate_keypair, PhantomKeyPair
    kp = generate_keypair(64)
    data = kp.serialize(passphrase="strongpassphrase")
    kp2 = PhantomKeyPair.deserialize(data, passphrase="strongpassphrase")
    assert kp2.x25519_public_bytes == kp.x25519_public_bytes
