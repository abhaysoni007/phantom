"""
.phantom file format:
[4B magic][2B version][2B flags][32B ephemeral_pubkey][32B biography_commitment]
[4B nist_score float][12B nonce][8B payload_len][payload][biography_block][64B sig]
"""
import struct
import msgpack
from phantom.core.crypto.encrypt import encrypt_bytes, decrypt_bytes, AuthenticationError
from phantom.core.crypto.signatures import sign, verify
from phantom.core.protocol.handshake import ephemeral_ecdh, recipient_ecdh
from phantom.core.protocol.verify import verify_biography, BiographyRejected
from phantom.core.primes.biography import PrimeBiography

MAGIC = b"\x50\x48\x41\x4E"
VERSION = 1


def _build_header(ephemeral_pub: bytes, bio_commitment: bytes, nist_score: float, nonce: bytes, payload_len: int) -> bytes:
    return (
        MAGIC
        + struct.pack(">HH", VERSION, 0)
        + ephemeral_pub
        + bio_commitment
        + struct.pack(">f", nist_score)
        + nonce
        + struct.pack(">Q", payload_len)
    )


def encrypt_file(
    plaintext: bytes,
    recipient_keypair,
    sender_keypair,
    original_filename: str = None,
) -> bytes:
    # Only recipient's public key and biography commitment are needed — no full biography required.
    # The sender's biography is embedded in the file (proves sender entropy quality).
    # The recipient's commitment acts as a KDF salt binding the session to their keypair.
    recipient_commitment = recipient_keypair.biography.commitment
    ephemeral_pub, session_key = ephemeral_ecdh(recipient_keypair.x25519_public_bytes, recipient_commitment)
    nonce, ciphertext = encrypt_bytes(session_key, plaintext)
    sender_bio = sender_keypair.biography
    header = _build_header(ephemeral_pub, recipient_commitment, sender_bio.entropy_nist_score, nonce, len(ciphertext))
    bio_payload = {"biography": sender_bio.serialize()}
    if original_filename:
        bio_payload["original_filename"] = original_filename
    bio_block = msgpack.packb(bio_payload, use_bin_type=True)
    bio_nonce, bio_ct = encrypt_bytes(session_key, bio_block)
    enc_bio = bio_nonce + struct.pack(">Q", len(bio_ct)) + bio_ct
    import hashlib
    # AES-GCM tag (last 16B) commits to full ciphertext — sign tag not full CT
    payload_to_sign = hashlib.sha256(header + ciphertext[-16:] + recipient_commitment).digest()
    sig = sign(sender_keypair.ed25519_private, payload_to_sign)
    return header + ciphertext + enc_bio + sig


def decrypt_file(
    data: bytes,
    recipient_keypair,
    sender_pubkey_bytes: bytes,
) -> bytes:
    # Parse header
    off = 0
    magic = data[off:off+4]; off += 4
    if magic != MAGIC:
        raise ValueError("Invalid PHANTOM magic bytes")
    version, flags = struct.unpack(">HH", data[off:off+4]); off += 4
    ephemeral_pub = data[off:off+32]; off += 32
    bio_commitment = data[off:off+32]; off += 32
    nist_score, = struct.unpack(">f", data[off:off+4]); off += 4
    nonce = data[off:off+12]; off += 12
    payload_len, = struct.unpack(">Q", data[off:off+8]); off += 8

    ciphertext = data[off:off+payload_len]; off += payload_len

    # Derive session key
    session_key = recipient_ecdh(recipient_keypair.x25519_private, ephemeral_pub, bio_commitment)

    # Decrypt biography block
    bio_nonce = data[off:off+12]; off += 12
    bio_ct_len, = struct.unpack(">Q", data[off:off+8]); off += 8
    bio_ct = data[off:off+bio_ct_len]; off += bio_ct_len
    sig = data[off:off+64]

    bio_block = decrypt_bytes(session_key, bio_nonce, bio_ct)
    bio_data = msgpack.unpackb(bio_block, raw=False)
    biography = PrimeBiography.deserialize(bio_data["biography"])
    original_filename = bio_data.get("original_filename")

    # Verify sender's biography self-consistency BEFORE decryption of payload.
    # biography.commitment is the sender's commitment; bio_commitment in the header
    # is the recipient's commitment (used as KDF salt) — they are intentionally different.
    verify_biography(biography, strict=False)

    # Verify signature
    import hashlib
    header = data[:4+4+32+32+4+12+8]
    payload_to_sign = hashlib.sha256(header + ciphertext[-16:] + bio_commitment).digest()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    sender_pub = Ed25519PublicKey.from_public_bytes(sender_pubkey_bytes)
    if not verify(sender_pub, payload_to_sign, sig):
        raise ValueError("Signature verification failed")

    return decrypt_bytes(session_key, nonce, ciphertext), original_filename
