"""
Multi-recipient envelope: O(N) key headers, O(1) payload.
Format (msgpack):
  version: 2
  recipients: list of {ephem_pub: bytes(32), bio_commit: bytes(32), wrap_nonce: bytes(12), wrapped_key: bytes}
  nonce: bytes(12)
  ciphertext: bytes
  sig: bytes(64)  — Ed25519 over sha256(recipients_canonical + nonce + ciphertext)
"""
import hashlib
import os
import msgpack
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from phantom.core.crypto.signatures import sign, verify


class NotARecipientError(Exception):
    pass


def encrypt_multi(
    plaintext: bytes,
    recipients: list,  # [(x25519_pub_32bytes, bio_commitment_32bytes), ...]
    sender_ed25519_private,
) -> bytes:
    """
    1. Generate one random session key
    2. Encrypt plaintext once with session key (AES-256-GCM)
    3. For each recipient: fresh ephemeral X25519 -> ECDH -> wrap session key
    4. Sign over sha256(recipients_canonical + nonce + ciphertext)
    5. Return msgpack-serialized envelope
    """
    session_key = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(session_key).encrypt(nonce, plaintext, None)

    recipient_headers = []
    for rec_pub_bytes, bio_commit in recipients:
        ephem_priv = X25519PrivateKey.generate()
        ephem_pub = ephem_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        rec_pub_key = X25519PublicKey.from_public_bytes(rec_pub_bytes)
        raw_shared = ephem_priv.exchange(rec_pub_key)
        wrap_key = hashlib.sha256(raw_shared + bio_commit).digest()
        wrap_nonce = os.urandom(12)
        wrapped = AESGCM(wrap_key).encrypt(wrap_nonce, session_key, bio_commit)
        recipient_headers.append({
            "ephem_pub": ephem_pub,
            "bio_commit": bio_commit,
            "wrap_nonce": wrap_nonce,
            "wrapped_key": wrapped,
        })

    canonical = msgpack.packb(recipient_headers, use_bin_type=True)
    to_sign = hashlib.sha256(canonical + nonce + ciphertext).digest()
    sig = sign(sender_ed25519_private, to_sign)

    return msgpack.packb({
        "version": 2,
        "recipients": recipient_headers,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "sig": sig,
    }, use_bin_type=True)


def decrypt_multi(
    envelope_bytes: bytes,
    recipient_x25519_private,
    recipient_biography,
) -> bytes:
    """
    1. Parse envelope
    2. Find recipient header whose bio_commit matches recipient_biography.commitment
    3. ECDH -> unwrap session key
    4. Decrypt payload
    5. Raises NotARecipientError if no matching header found
    """
    env = msgpack.unpackb(envelope_bytes, raw=False)
    if env.get("version") != 2:
        raise ValueError(f"Unsupported envelope version: {env.get('version')}")

    nonce = env["nonce"]
    ciphertext = env["ciphertext"]
    recipients = env["recipients"]

    session_key = None
    for hdr in recipients:
        bio_commit = hdr["bio_commit"]
        if bio_commit != recipient_biography.commitment:
            continue
        ephem_pub_key = X25519PublicKey.from_public_bytes(hdr["ephem_pub"])
        raw_shared = recipient_x25519_private.exchange(ephem_pub_key)
        wrap_key = hashlib.sha256(raw_shared + bio_commit).digest()
        try:
            session_key = AESGCM(wrap_key).decrypt(hdr["wrap_nonce"], hdr["wrapped_key"], bio_commit)
            break
        except Exception:
            continue

    if session_key is None:
        raise NotARecipientError("No matching recipient header — not a recipient of this envelope")

    return AESGCM(session_key).decrypt(nonce, ciphertext, None)
