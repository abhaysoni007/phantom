"""
.phantom v3 envelope format (generation-binding).

Header (92 bytes):
    [4B magic "PHN3"][2B version=3][2B flags]
    [32B ephemeral_pub][32B salt = recipient transcript hash]
    [12B nonce][8B payload_len]
Body:
    [payload_len  ciphertext]                         AES-256-GCM(session_key)
    [4B sender_transcript_len][sender_transcript]     sender provenance (public)
    [12B meta_nonce][4B meta_len][meta_ct]            AES-256-GCM({filename?})
    [64B signature]                                   raw-scalar Ed25519

Session key = HKDF-SHA256(ECDH(ephemeral, recipient_pk_enc), salt = recipient
transcript hash). The salt binds every session to how the recipient's key was
generated. The sender's transcript is verified by the recipient on decrypt.
"""
import hashlib
import struct

import msgpack

from phantom.core.crypto.encrypt import encrypt_bytes, decrypt_bytes
from phantom.core.protocol.handshake import ephemeral_ecdh, recipient_ecdh
from phantom.core.provenance.sign import raw_sign, raw_verify
from phantom.core.provenance.transcript import (
    serialize as serialize_transcript,
    deserialize as deserialize_transcript,
    verify_transcript,
    transcript_hash,
)

MAGIC = b"PHN3"
VERSION = 3
_HEADER_LEN = 4 + 4 + 32 + 32 + 12 + 8   # 92


class NotRecipientError(Exception):
    pass


def _build_header(ephemeral_pub: bytes, salt: bytes, nonce: bytes, payload_len: int) -> bytes:
    return (
        MAGIC
        + struct.pack(">HH", VERSION, 0)
        + ephemeral_pub
        + salt
        + nonce
        + struct.pack(">Q", payload_len)
    )


def encrypt_file(plaintext, recipient_keypair, sender_keypair, beacon, original_filename=None):
    # Sender-side gate: refuse to encrypt to a key that fails generation binding.
    verify_transcript(recipient_keypair.transcript, beacon)

    salt = transcript_hash(recipient_keypair.transcript)
    ephemeral_pub, session_key = ephemeral_ecdh(recipient_keypair.pk_enc, salt)
    nonce, ciphertext = encrypt_bytes(session_key, plaintext)
    header = _build_header(ephemeral_pub, salt, nonce, len(ciphertext))

    sender_t = serialize_transcript(sender_keypair.transcript)
    meta = msgpack.packb(
        {"original_filename": original_filename} if original_filename else {},
        use_bin_type=True,
    )
    meta_nonce, meta_ct = encrypt_bytes(session_key, meta)

    payload_to_sign = hashlib.sha256(header + ciphertext[-16:] + salt).digest()
    sig = raw_sign(sender_keypair.x_sig, sender_keypair.pk_sig, payload_to_sign)

    return (
        header
        + ciphertext
        + struct.pack(">I", len(sender_t)) + sender_t
        + meta_nonce + struct.pack(">I", len(meta_ct)) + meta_ct
        + sig
    )


def decrypt_file(data, recipient_keypair, expected_sender_pk_sig, beacon):
    off = 0
    if data[off:off + 4] != MAGIC:
        raise ValueError("Invalid PHANTOM v3 magic bytes")
    off += 4
    version, flags = struct.unpack(">HH", data[off:off + 4]); off += 4
    if version != VERSION:
        raise ValueError(f"Unsupported envelope version {version}")
    ephemeral_pub = data[off:off + 32]; off += 32
    salt = data[off:off + 32]; off += 32
    nonce = data[off:off + 12]; off += 12
    payload_len, = struct.unpack(">Q", data[off:off + 8]); off += 8

    if salt != transcript_hash(recipient_keypair.transcript):
        raise NotRecipientError("envelope not addressed to this keypair")

    ciphertext = data[off:off + payload_len]; off += payload_len

    st_len, = struct.unpack(">I", data[off:off + 4]); off += 4
    sender_t_bytes = data[off:off + st_len]; off += st_len
    meta_nonce = data[off:off + 12]; off += 12
    meta_len, = struct.unpack(">I", data[off:off + 4]); off += 4
    meta_ct = data[off:off + meta_len]; off += meta_len
    sig = data[off:off + 64]

    sender_t = deserialize_transcript(sender_t_bytes)

    # Verify sender identity and provenance BEFORE releasing plaintext.
    if sender_t.pk_sig != expected_sender_pk_sig:
        raise ValueError("sender identity key does not match expected")
    header = data[:_HEADER_LEN]
    payload_to_sign = hashlib.sha256(header + ciphertext[-16:] + salt).digest()
    if not raw_verify(expected_sender_pk_sig, payload_to_sign, sig):
        raise ValueError("Signature verification failed")
    verify_transcript(sender_t, beacon)

    session_key = recipient_ecdh(recipient_keypair.x_enc, ephemeral_pub, salt)
    meta = msgpack.unpackb(decrypt_bytes(session_key, meta_nonce, meta_ct), raw=False)
    plaintext = decrypt_bytes(session_key, nonce, ciphertext)
    return plaintext, meta.get("original_filename")
