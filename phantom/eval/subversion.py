"""
Subversion-evaluation generators (paper Figure 1).

These construct honest and adversarial keypair transcripts to measure what the
generation-binding scheme catches, bounds, or (honestly) does not catch.
"""
import hashlib

from phantom.core.provenance import ed25519 as ec
from phantom.core.provenance.derive import derive_keypair, tweak
from phantom.core.provenance.transcript import (
    build_keypair_transcript,
    verify_transcript,
    TranscriptRejected,
    Transcript,
    KeypairSecrets,
    SUITE_ID,
    _commit,
)


def honest_baseline(beacon, n: int, r_c: int, r_d: int):
    """Generate n honest keypairs; return (accepted, rejected) by verification."""
    accepted = rejected = 0
    for _ in range(n):
        _, t = build_keypair_transcript(beacon, r_c, r_d)
        try:
            verify_transcript(t, beacon)
            accepted += 1
        except TranscriptRejected:
            rejected += 1
    return accepted, rejected


def _klepto_e(attacker_key: bytes, domain_tag: bytes, round: int) -> int:
    """The kleptographic 'entropy': e = PRF_k(tag, round), fully attacker-known."""
    digest = hashlib.sha512(
        b"KLEPTO" + attacker_key + domain_tag + round.to_bytes(8, "big")
    ).digest()
    return int.from_bytes(digest, "little") % ec.L


def klepto_generator(beacon, attacker_key: bytes, r_c: int, r_d: int):
    """(c) Subverted generator whose entropy is a PRF of the attacker's key.

    Produces a transcript that PASSES verify_transcript — the scheme cannot
    detect this non-interactively (scope theorem). Its value is attributability:
    see attribute_klepto_key.
    """
    b_rc = beacon.value(r_c)
    b_rd = beacon.value(r_d)
    e_enc = _klepto_e(attacker_key, b"enc", r_d)
    e_sig = _klepto_e(attacker_key, b"sig", r_d)
    d_enc = derive_keypair(e_enc, beacon=b_rd, domain_tag=b"enc")
    d_sig = derive_keypair(e_sig, beacon=b_rd, domain_tag=b"sig")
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


def honest_hit_rate(beacon, target_predicate, r_c: int, r_d: int, n: int) -> float:
    """Fraction of honest keygens whose pk_enc lands in the marked (weak) set."""
    hits = 0
    for _ in range(n):
        _, t = build_keypair_transcript(beacon, r_c, r_d)
        if target_predicate(t.pk_enc):
            hits += 1
    return hits / n


def steering_grind(beacon, target_predicate, r_c: int, r_d: int, max_attempts: int):
    """(a) Attacker WITH the derive-round beacon value grinds e until pk lands in
    the marked set. Returns (attempts_used, transcript) or (None, None).

    This is the attack the beacon-sandwich forbids: it is only possible if the
    attacker can evaluate pk, i.e. already knows b_rd. When the commit must be
    fixed before b_rd is published, this degrades to honest_hit_rate.
    """
    for i in range(max_attempts):
        _, t = build_keypair_transcript(beacon, r_c, r_d)
        if target_predicate(t.pk_enc):
            return i + 1, t
    return None, None


def grinding_hit_probability(beacon, target_predicate, r_c, r_d, N, trials) -> float:
    """Empirical P(at least one of N registered candidates lands in the weak set).

    Demonstrates the corrected Theorem 2: the steering advantage scales with the
    number of registered commitments N (~ 1-(1-p)^N ≈ N·p), NOT the round window.
    The registration log caps N per identity at N_MAX and records every attempt.
    """
    hits = 0
    for _ in range(trials):
        for _ in range(N):
            _, t = build_keypair_transcript(beacon, r_c, r_d)
            if target_predicate(t.pk_enc):
                hits += 1
                break
    return hits / trials


def attribute_klepto_key(t: Transcript, attacker_key: bytes, beacon, domain_tag: bytes) -> int:
    """Recover the secret scalar from public data + the escrowed attacker key.

    Demonstrates that a kleptographic backdoor is forensically attributable:
    given the escrowed key, the private scalar is a public-data computation.
    """
    b_rd = beacon.value(t.r_d)
    e = _klepto_e(attacker_key, domain_tag, t.r_d)
    E = t.E_enc if domain_tag == b"enc" else t.E_sig
    h = tweak(E, beacon=b_rd, domain_tag=domain_tag)
    return (8 * (e + h)) % ec.L
