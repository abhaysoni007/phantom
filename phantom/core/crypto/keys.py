"""
PHANTOM v3 keypair — generation-bound keys.

A keypair is defined entirely by its transcript (public derivation evidence)
and the secret scalars derived from it. There is no separate "biography prime":
the encryption and signing keys ARE the attested objects. Any tampering with
generation is caught by verify_transcript, because the public keys are
recomputed from the committed entropy commitments and the beacon.
"""
import os
import msgpack
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from argon2.low_level import hash_secret_raw, Type

from phantom.core.provenance.transcript import (
    KeypairSecrets,
    Transcript,
    build_keypair_transcript,
    serialize as serialize_transcript,
    deserialize as deserialize_transcript,
    transcript_hash,
)

_ARGON2_TIME_COST = 3
_ARGON2_MEMORY_COST = 65536   # 64 MiB
_ARGON2_PARALLELISM = 4
_ARGON2_HASH_LEN = 32
_ARGON2_SALT_LEN = 16
_KEY_FILE_MAGIC_ENC = b"\x50\x4B\x33\x45"   # PK3E — v3 encrypted keypair


class KeyDecryptionError(Exception):
    pass


def _argon2id_key(passphrase: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=passphrase.encode(),
        salt=salt,
        time_cost=_ARGON2_TIME_COST,
        memory_cost=_ARGON2_MEMORY_COST,
        parallelism=_ARGON2_PARALLELISM,
        hash_len=_ARGON2_HASH_LEN,
        type=Type.ID,
    )


class PhantomKeyPair:
    def __init__(self, secrets: KeypairSecrets, transcript: Transcript):
        self.secrets = secrets
        self.transcript = transcript

    @property
    def pk_enc(self) -> bytes:
        return self.transcript.pk_enc

    @property
    def pk_sig(self) -> bytes:
        return self.transcript.pk_sig

    @property
    def x_enc(self) -> int:
        return self.secrets.x_enc

    @property
    def x_sig(self) -> int:
        return self.secrets.x_sig

    @property
    def transcript_hash(self) -> bytes:
        return transcript_hash(self.transcript)

    def serialize(self, passphrase: str | None = None) -> bytes:
        """Encrypt keypair with Argon2id + AES-256-GCM. Passphrase >= 8 chars.

        Format: MAGIC(4) | salt(16) | nonce(12) | AES-256-GCM(payload)
        """
        if not passphrase or len(passphrase) < 8:
            raise ValueError("Passphrase required and must be at least 8 characters")
        payload = msgpack.packb(
            {
                "e_enc": self.secrets.e_enc.to_bytes(32, "big"),
                "x_enc": self.secrets.x_enc.to_bytes(32, "big"),
                "e_sig": self.secrets.e_sig.to_bytes(32, "big"),
                "x_sig": self.secrets.x_sig.to_bytes(32, "big"),
                "transcript": serialize_transcript(self.transcript),
            },
            use_bin_type=True,
        )
        salt = os.urandom(_ARGON2_SALT_LEN)
        key = _argon2id_key(passphrase, salt)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, payload, None)
        return _KEY_FILE_MAGIC_ENC + salt + nonce + ct

    @classmethod
    def deserialize(cls, data: bytes, passphrase: str | None = None) -> "PhantomKeyPair":
        magic = data[:4]
        if magic != _KEY_FILE_MAGIC_ENC:
            raise KeyDecryptionError("Not a PHANTOM v3 key file (bad magic)")
        if passphrase is None:
            raise KeyDecryptionError("Key file is encrypted — passphrase required")
        salt = data[4:20]
        nonce = data[20:32]
        ct = data[32:]
        key = _argon2id_key(passphrase, salt)
        try:
            payload = AESGCM(key).decrypt(nonce, ct, None)
        except InvalidTag:
            raise KeyDecryptionError("Wrong passphrase or corrupted key file")
        p = msgpack.unpackb(payload, raw=False)
        secrets = KeypairSecrets(
            e_enc=int.from_bytes(p["e_enc"], "big"),
            x_enc=int.from_bytes(p["x_enc"], "big"),
            e_sig=int.from_bytes(p["e_sig"], "big"),
            x_sig=int.from_bytes(p["x_sig"], "big"),
        )
        return cls(secrets, deserialize_transcript(p["transcript"]))


def generate_keypair(beacon, r_c: int, r_d: int) -> PhantomKeyPair:
    """Generate a generation-bound keypair anchored to the given beacon window."""
    secrets, transcript = build_keypair_transcript(beacon, r_c, r_d)
    return PhantomKeyPair(secrets, transcript)
