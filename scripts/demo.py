"""
PHANTOM v3 — 90-second demo (paper Figure 1 / RWC talk).

Run:  python scripts/demo.py

Shows, against REAL League-of-Entropy drand randomness (committed offline):
  1. a key whose public value is a verifiable "birth certificate" — anyone
     recomputes pk from the transcript, no secret needed;
  2. a subverted (steering/tampered) generator whose key the sender REFUSES
     to encrypt to — subversion is not detected after the fact, it is rejected;
  3. a kleptographic generator whose key PASSES verification (honest scope
     limit) but whose secret is re-derivable from public data + the escrowed
     backdoor key — subversion made attributable.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phantom.core.provenance import ed25519 as ec
from phantom.core.provenance.drand import DrandBeacon
from phantom.core.provenance.transform import tweak
from phantom.core.crypto.keys import generate_keypair
from phantom.core.protocol.envelope import encrypt_file
from phantom.core.protocol.verify import TranscriptRejected
from phantom.core.provenance.transcript import Transcript, verify_transcript
from phantom.eval.subversion import klepto_generator, attribute_klepto_key

R_C, R_D = 1000, 1002


def _bar(t):
    print("\n" + "=" * 70 + f"\n  {t}\n" + "=" * 70)


def _real_drand_beacon():
    fx = json.load(open(os.path.join(os.path.dirname(__file__), "..", "phantom",
                                     "tests", "fixtures", "drand_default.json")))
    beacon = DrandBeacon(public_key=bytes.fromhex(fx["public_key"]))
    for r in fx["rounds"]:
        beacon.add_round(r["round"], bytes.fromhex(r["signature"]),
                         bytes.fromhex(r["previous_signature"]))
    return beacon, fx["public_key"]


def main():
    beacon, pk_hex = _real_drand_beacon()
    print(f"drand default chain pinned: {pk_hex[:32]}...  (real League-of-Entropy)")

    _bar("1.  A key with a verifiable birth certificate")
    kp = generate_keypair(beacon, R_C, R_D)
    t = kp.transcript
    print(f"  pk_enc      = {t.pk_enc.hex()}")
    print(f"  E_enc       = {t.E_enc.hex()}")
    print(f"  rounds      = commit r_c={t.r_c}, derive r_d={t.r_d}")
    # Independent recomputation — no secret, just public transcript + beacon.
    h = tweak(t.E_enc, beacon.value(t.r_d), b"enc", ec.L)
    recomputed = ec.point_encode(
        ec.scalar_mul(8, ec.point_add(ec.point_decode(t.E_enc), ec.scalar_mul(h, ec.B)))
    )
    print(f"  recomputed  = {recomputed.hex()}")
    print(f"  MATCH       = {recomputed == t.pk_enc}   <- anyone can verify the key was honestly derived")

    _bar("2.  A subverted (steering) generator - sender REFUSES")
    bob = generate_keypair(beacon, R_C, R_D)
    steered = Transcript(**{**bob.transcript.__dict__,
                            "pk_enc": kp.transcript.pk_enc})   # pk not the recomputation
    bob.transcript = steered
    try:
        encrypt_file(b"secret", bob, kp, beacon)
        print("  ERROR: subverted key was accepted (should not happen)")
    except TranscriptRejected as e:
        print(f"  sender refuses to encrypt: TranscriptRejected")
        print(f"    reason: {e}")

    _bar("3.  A kleptographic generator - PASSES, but attributable")
    secrets, kt = klepto_generator(beacon, attacker_key=b"backdoor-key", r_c=R_C, r_d=R_D)
    print(f"  verify_transcript(klepto key) = {verify_transcript(kt, beacon)}   <- honestly, it passes")
    recovered = attribute_klepto_key(kt, b"backdoor-key", beacon, b"enc")
    ok = ec.point_encode(ec.scalar_mul(recovered, ec.B)) == kt.pk_enc
    print(f"  with the escrowed backdoor key, the SECRET scalar is re-derived from public data: {ok}")
    print(f"    recovered x_enc == real x_enc: {recovered == secrets.x_enc}")

    _bar("Summary")
    print("  honest key   -> verifiable by recomputation (zero proof bytes)")
    print("  steered key  -> refused at encryption time")
    print("  klepto key   -> not prevented, but publicly attributable")
    print("  Claim: key-generation subversion is made evident and attributable,")
    print("         and (steering/post-hoc) prevented under beacon + log — never trusted away.\n")


if __name__ == "__main__":
    main()
