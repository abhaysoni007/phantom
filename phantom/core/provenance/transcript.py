"""
Generation-binding transcript — the public derivation record for a keypair.

Replaces PrimeBiography. Where the biography *self-reported* metadata (unsound,
see YY96), the transcript records only publicly recomputable evidence:

    e_enc, e_sig  <- secret entropy scalars
    E_enc, E_sig  =  e*B                                      (commitments)
    b_rc          =  beacon.value(r_c)                        (commit round)
    commit        =  SHA3-256(suite || E_enc || E_sig || b_rc)  (binds E before r_d)
    b_rd          =  beacon.value(r_d)                        (derive round)
    pk_enc/pk_sig =  8*(E + h*B),  h = tweak(E, b_rd, tag)     (recomputable)

verify_transcript recomputes pk_enc/pk_sig from public data and enforces the
grinding window r_d - r_c <= Q_MAX. Its SHA3-256 hash is the live HKDF salt.
"""
import hashlib
from dataclasses import dataclass

import msgpack

from phantom.core.provenance import ed25519 as ec
from phantom.core.provenance.beacon import Q_MAX
from phantom.core.provenance.derive import (
    generate_secret,
    derive_keypair,
    tweak,
    DerivationError,
)

SUITE_ID = b"PHANTOM-v3-ed25519"
_TAG_ENC = b"enc"
_TAG_SIG = b"sig"


class TranscriptRejected(Exception):
    pass


@dataclass(frozen=True)
class KeypairSecrets:
    e_enc: int
    x_enc: int
    e_sig: int
    x_sig: int


@dataclass
class Transcript:
    suite_id: bytes
    chain_id: bytes
    r_c: int
    r_d: int
    commit: bytes
    E_enc: bytes
    E_sig: bytes
    pk_enc: bytes
    pk_sig: bytes


def _commit(E_enc: bytes, E_sig: bytes, b_rc: bytes) -> bytes:
    return hashlib.sha3_256(SUITE_ID + E_enc + E_sig + b_rc).digest()


def build_keypair_transcript(beacon, r_c: int, r_d: int):
    """Generate a fresh generation-bound keypair and its transcript.

    Returns (KeypairSecrets, Transcript). Secrets are private; the transcript
    is public and travels with the key.
    """
    b_rc = beacon.value(r_c)
    b_rd = beacon.value(r_d)

    e_enc = generate_secret()
    e_sig = generate_secret()
    d_enc = derive_keypair(e_enc, beacon=b_rd, domain_tag=_TAG_ENC)
    d_sig = derive_keypair(e_sig, beacon=b_rd, domain_tag=_TAG_SIG)

    t = Transcript(
        suite_id=SUITE_ID,
        chain_id=beacon.chain_id,
        r_c=r_c,
        r_d=r_d,
        commit=_commit(d_enc.E, d_sig.E, b_rc),
        E_enc=d_enc.E,
        E_sig=d_sig.E,
        pk_enc=d_enc.pk,
        pk_sig=d_sig.pk,
    )
    secrets = KeypairSecrets(e_enc=e_enc, x_enc=d_enc.x, e_sig=e_sig, x_sig=d_sig.x)
    return secrets, t


def _canonical(t: Transcript) -> bytes:
    """Deterministic serialization — ints and bytes ONLY, never floats."""
    return msgpack.packb(
        {
            "suite_id": t.suite_id,
            "chain_id": t.chain_id,
            "r_c": t.r_c,
            "r_d": t.r_d,
            "commit": t.commit,
            "E_enc": t.E_enc,
            "E_sig": t.E_sig,
            "pk_enc": t.pk_enc,
            "pk_sig": t.pk_sig,
        },
        use_bin_type=True,
    )


def transcript_hash(t: Transcript) -> bytes:
    """SHA3-256 over the canonical transcript — the live HKDF salt."""
    return hashlib.sha3_256(_canonical(t)).digest()


def serialize(t: Transcript) -> bytes:
    return _canonical(t)


def deserialize(data: bytes) -> Transcript:
    d = msgpack.unpackb(data, raw=False)
    return Transcript(
        suite_id=d["suite_id"],
        chain_id=d["chain_id"],
        r_c=d["r_c"],
        r_d=d["r_d"],
        commit=d["commit"],
        E_enc=d["E_enc"],
        E_sig=d["E_sig"],
        pk_enc=d["pk_enc"],
        pk_sig=d["pk_sig"],
    )


def verify_transcript(t: Transcript, beacon) -> bool:
    """Recompute the public keys and enforce policy. True on success, else raise.

    Raises TranscriptRejected on any structural, binding, or policy failure.
    """
    if t.suite_id != SUITE_ID:
        raise TranscriptRejected(f"unknown suite {t.suite_id!r}")
    if t.chain_id != beacon.chain_id:
        raise TranscriptRejected("beacon chain mismatch")
    if not (t.r_c < t.r_d):
        raise TranscriptRejected("non-increasing beacon window (r_c >= r_d)")
    if t.r_d - t.r_c > Q_MAX:
        raise TranscriptRejected(
            f"grinding window {t.r_d - t.r_c} exceeds Q_MAX={Q_MAX}"
        )

    b_rc = beacon.value(t.r_c)
    b_rd = beacon.value(t.r_d)

    if _commit(t.E_enc, t.E_sig, b_rc) != t.commit:
        raise TranscriptRejected("commit does not bind E to the commit-round beacon")

    for E, pk, tag in ((t.E_enc, t.pk_enc, _TAG_ENC), (t.E_sig, t.pk_sig, _TAG_SIG)):
        try:
            E_point = ec.point_decode(E)
        except ValueError as exc:
            raise TranscriptRejected(f"invalid E encoding: {exc}") from exc
        if ec.is_small_order(E_point):
            raise TranscriptRejected("small-order E rejected")
        h = tweak(E, beacon=b_rd, domain_tag=tag)
        recomputed = ec.point_encode(
            ec.scalar_mul(8, ec.point_add(E_point, ec.scalar_mul(h, ec.B)))
        )
        if recomputed != pk:
            raise TranscriptRejected(f"pk recomputation mismatch for tag {tag!r}")
    return True
