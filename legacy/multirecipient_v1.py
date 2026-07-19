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
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes as _hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from phantom.core.crypto.signatures import sign, verify


class NotARecipientError(Exception):
    pass


def _derive_wrap_key(raw_shared: bytes, bio_commit: bytes) -> bytes:
    return HKDF(
        algorithm=_hashes.SHA256(),
        length=32,
        salt=bio_commit,
        info=b"PHANTOM-wrap-key-v2",
    ).derive(raw_shared)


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
    if not recipients:
        raise ValueError("At least one recipient required")

    session_key = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(session_key).encrypt(nonce, plaintext, None)

    recipient_headers = []
    for rec_pub_bytes, bio_commit in recipients:
        ephem_priv = X25519PrivateKey.generate()
        ephem_pub = ephem_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        rec_pub_key = X25519PublicKey.from_public_bytes(rec_pub_bytes)
        raw_shared = ephem_priv.exchange(rec_pub_key)
        wrap_key = _derive_wrap_key(raw_shared, bio_commit)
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
    sender_ed25519_pubkey=None,  # bytes(32) or Ed25519PublicKey — if provided, verify sig
) -> bytes:
    """
    1. Parse envelope
    2. Optionally verify sender signature to detect header substitution
    3. Find recipient header whose bio_commit matches recipient_biography.commitment
    4. ECDH -> unwrap session key
    5. Decrypt payload
    6. Raises NotARecipientError if no matching header found
    """
    env = msgpack.unpackb(envelope_bytes, raw=False)
    if env.get("version") != 2:
        raise ValueError(f"Unsupported envelope version: {env.get('version')}")

    nonce = env["nonce"]
    ciphertext = env["ciphertext"]
    recipients = env["recipients"]

    # Verify sender signature if provided
    if sender_ed25519_pubkey is not None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _Ed25519PubKey
        if isinstance(sender_ed25519_pubkey, bytes):
            sender_pub = _Ed25519PubKey.from_public_bytes(sender_ed25519_pubkey)
        else:
            sender_pub = sender_ed25519_pubkey
        canonical = msgpack.packb(recipients, use_bin_type=True)
        to_verify = hashlib.sha256(canonical + nonce + ciphertext).digest()
        if not verify(sender_pub, to_verify, env["sig"]):
            raise ValueError("Envelope signature verification failed — header substitution detected")

    session_key = None
    for hdr in recipients:
        bio_commit = hdr["bio_commit"]
        if bio_commit != recipient_biography.commitment:
            continue
        ephem_pub_key = X25519PublicKey.from_public_bytes(hdr["ephem_pub"])
        raw_shared = recipient_x25519_private.exchange(ephem_pub_key)
        wrap_key = _derive_wrap_key(raw_shared, bio_commit)
        try:
            session_key = AESGCM(wrap_key).decrypt(hdr["wrap_nonce"], hdr["wrapped_key"], bio_commit)
            break
        except Exception as _e:
            from cryptography.exceptions import InvalidTag
            if isinstance(_e, InvalidTag):
                continue
            raise

    if session_key is None:
        raise NotARecipientError("No matching recipient header — not a recipient of this envelope")

    return AESGCM(session_key).decrypt(nonce, ciphertext, None)
