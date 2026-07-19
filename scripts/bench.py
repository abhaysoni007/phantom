"""Real performance/space metrics for PHANTOM v3 (pure-Python reference impl)."""
import json
import os
import time
import tracemalloc

from phantom.core.provenance.beacon import FixtureBeacon
from phantom.core.provenance import ed25519 as ec
from phantom.core.provenance.groups import Ed25519Group, P256Group
from phantom.core.provenance.transform import generate_secret, derive_keypair, verify_gen
from phantom.core.provenance.transcript import (
    build_keypair_transcript,
    verify_transcript,
    serialize as ser_t,
    transcript_hash,
)
from phantom.core.provenance.sign import raw_sign, raw_verify, ecdh_shared
from phantom.core.provenance.drand import DrandBeacon
from phantom.core.crypto.keys import generate_keypair
from phantom.core.crypto.encrypt import encrypt_bytes, decrypt_bytes
from phantom.core.protocol.envelope import encrypt_file, decrypt_file

B = FixtureBeacon(chain_id=b"bench")


def timeit(fn, n):
    fn()  # warm
    t = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t) / n * 1000  # ms


def main():
    R = {}

    # --- keygen / verify (ed25519) ---
    R["keygen_ms"] = round(timeit(lambda: build_keypair_transcript(B, 10, 12), 40), 2)
    _, t = build_keypair_transcript(B, 10, 12)
    R["verify_transcript_ms"] = round(timeit(lambda: verify_transcript(t, B), 60), 2)

    # --- per-group derive ---
    ed, p2 = Ed25519Group(), P256Group()
    e = generate_secret(ed.order)
    R["derive_ed25519_ms"] = round(timeit(lambda: derive_keypair(ed, e, b"r", b"enc"), 80), 2)
    e2 = generate_secret(p2.order)
    R["derive_p256_ms"] = round(timeit(lambda: derive_keypair(p2, e2, b"r", b"enc"), 80), 2)

    # --- sign / verify / ecdh ---
    d = derive_keypair(ed, e, b"r", b"sig")
    R["raw_sign_ms"] = round(timeit(lambda: raw_sign(d.x, d.pk, b"m"), 120), 2)
    sig = raw_sign(d.x, d.pk, b"m")
    R["raw_verify_ms"] = round(timeit(lambda: raw_verify(d.pk, b"m", sig), 120), 2)
    d2 = derive_keypair(ed, generate_secret(ed.order), b"r", b"enc")
    R["ecdh_ms"] = round(timeit(lambda: ecdh_shared(d.x, d2.pk), 120), 2)

    # --- AES throughput ---
    key = os.urandom(32)
    for label, size in [("1MB", 1 << 20), ("10MB", 10 << 20)]:
        data = os.urandom(size)
        ms = timeit(lambda: encrypt_bytes(key, data), 5)
        R[f"aes_encrypt_{label}_ms"] = round(ms, 2)
        R[f"aes_throughput_{label}_MBps"] = round((size / (1 << 20)) / (ms / 1000), 1)

    # --- BLS beacon verify (real drand round, offline fixture) ---
    fx = json.load(open("phantom/tests/fixtures/drand_default.json"))
    db = DrandBeacon(public_key=bytes.fromhex(fx["public_key"]))
    r0 = fx["rounds"][0]
    def bls_once():
        db._verified.clear()
        db.add_round(r0["round"], bytes.fromhex(r0["signature"]), bytes.fromhex(r0["previous_signature"]))
        db.value(r0["round"])
    R["bls_beacon_verify_ms"] = round(timeit(bls_once, 8), 1)

    # --- full protocol (keygen excluded): encrypt+decrypt 1MB ---
    a = generate_keypair(B, 10, 12)
    b = generate_keypair(B, 10, 12)
    pt = os.urandom(1 << 20)
    def enc_dec():
        blob = encrypt_file(pt, b, a, B)
        decrypt_file(blob, b, a.pk_sig, B)
    R["envelope_1MB_roundtrip_ms"] = round(timeit(enc_dec, 5), 2)

    # --- SPACE / sizes ---
    R["transcript_bytes"] = len(ser_t(t))
    R["transcript_hash_bytes"] = len(transcript_hash(t))
    R["pubkey_bytes"] = len(t.pk_enc)
    R["proof_bytes"] = 0
    blob = encrypt_file(b"x" * 1000, b, a, B)
    R["envelope_overhead_bytes"] = len(blob) - 1000
    R["keyfile_bytes"] = len(a.serialize(passphrase="benchpass1"))

    # --- MEMORY (peak, keygen + verify) ---
    tracemalloc.start()
    s, tt = build_keypair_transcript(B, 10, 12)
    verify_transcript(tt, B)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    R["peak_mem_keygen_verify_KB"] = round(peak / 1024, 1)

    print(json.dumps(R, indent=2))


if __name__ == "__main__":
    main()
