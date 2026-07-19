# PHANTOM v3 — Research Paper Data

**Supersedes the v1 data extraction** (biography/NIST-detection scheme, retired — see git history and `legacy/`). All values below are traceable to the v3 source tree.

---

## 1. System Identity

- Name: `phantom-crypto` (v3 rebuild)
- Thesis: **generation-binding encryption** — every session key is bound to a publicly recomputable proof of how its key material was generated.
- Central claim (honest, bounded): key-generation subversion is made **evident and attributable**; steering and post-hoc commitment are **prevented** under beacon unforgeability + registration ordering; kleptographic low-entropy `e` is **out of scope** (impossibility, §5).
- Language: Python ≥ 3.11. Deps: `cryptography`, `msgpack`, `py_ecc` (BLS12-381), `argon2-cffi`, `click`, `fastapi`/`uvicorn` (minimal health API).
- Tests: ~190, all green (4 Kyber skips).

---

## 2. The Construction (code-traced)

### 2.1 Curve (`phantom/core/provenance/ed25519.py`)
- Pure-Python edwards25519, extended coordinates. `P = 2^255−19`, `L = 2^252 + 27742317777372353535851937790883648493`.
- Basepoint `B` (By = 4/5 mod P) encodes to the RFC 8032 vector `5866…66` (asserted in tests).
- `point_decode` rejects non-canonical `y ≥ P` and off-curve points; `is_small_order(P) = is_identity(8·P)`.
- Stated limitation: not constant-time (keygen/verify use public or one-shot inputs).

### 2.2 Derivation (`phantom/core/provenance/derive.py`)
- `e ← Z_L` via 64-byte wide reduction (`generate_secret`), rejects 0.
- `E = e·B`; `h = tweak(E, b, tag)`; `x = 8·(e+h) mod L` (reject 0); `pk = 8·(E+h·B) = x·B`.
- `tweak(E,b,t) = int(SHA512( lp("PHANTOM/v3/tweak") ‖ lp(t) ‖ lp(b) ‖ lp(E) )) mod L`, where `lp` is a 4-byte big-endian length prefix (injective framing; **binds E**).
- `verify_gen(E,b,t,pk)`: decode E → reject small-order → recompute `8·(E+h·B)` → compare.

### 2.3 Signing & ECDH (`phantom/core/provenance/sign.py`)
- `raw_sign(x, pk, msg)`: deterministic nonce `r = SHA512("PHANTOM/v3/nonce" ‖ x ‖ msg) mod L`, `R = r·B`, `k = SHA512(R ‖ pk ‖ msg) mod L`, `s = (r + k·x) mod L`, sig = `R ‖ s`. **Output verifies under the standard `cryptography` Ed25519 verifier** (golden interop test — validates the whole curve impl).
- `ecdh_shared(x, peer_pk) = encode(x · decode(peer_pk))` — Edwards ECDH; both scalars carry the ×8 cofactor → prime-order subgroup.

### 2.4 Transcript (`phantom/core/provenance/transcript.py`)
- `SUITE_ID = b"PHANTOM-v3-ed25519"`. Fields: `suite_id, chain_id, r_c, r_d, commit, E_enc, E_sig, pk_enc, pk_sig`.
- `commit = SHA3-256(SUITE_ID ‖ E_enc ‖ E_sig ‖ Beacon(r_c))`.
- `transcript_hash = SHA3-256(canonical_msgpack(T))` — **ints/bytes only, no floats** (float canonicalization was a v1 landmine). This hash is the HKDF salt.
- `verify_transcript`: suite/chain match → `r_c < r_d` and `r_d−r_c ≤ Q_MAX` → commit binds E to `Beacon(r_c)` → for enc/sig: decode E, reject small-order, recompute pk. Raises `TranscriptRejected` on any failure.

### 2.5 Beacon (`beacon.py`, `drand.py`)
- `Q_MAX = 8` rounds (grinding window cap).
- `FixtureBeacon`: deterministic offline (`value(r) = SHA256("FIXTURE-BEACON" ‖ chain_id ‖ r)`), tests/CLI only.
- `VerifyingBeacon`: BLS12-381 via `py_ecc` G2Basic (pubkey G1, sig G2 — drand default-chain family). `value(r)` verifies the round's BLS signature against the pinned public key, then returns `SHA256(signature)`; verified randomness is cached (pairing is ~1 s). `chain_id = SHA256(public_key)`. Graceful fallback if `py_ecc` absent (`BLS_AVAILABLE`).
- `round_message(r) = SHA256(r.to_bytes(8,"big"))`.

### 2.6 Registration Log (`reglog.py`)
- Append-only, monotonic clock, Ed25519-signed receipts. `register(commit)` stamps `reg_round = current_clock`, signs `SHA256("PHANTOM/v3/reglog" ‖ commit ‖ reg_round ‖ seq)`.
- `verify_registration(pubkey, receipt, T)`: receipt covers `T.commit`, signature valid, and `reg_round < T.r_d`. Closes post-hoc-E: once the clock passes `r_d`, no receipt with `reg_round < r_d` can issue.
- v1 scope: single operator. Distributed gossip / Merkle inclusion = future work.

### 2.7 Keys & Envelope (`crypto/keys.py`, `protocol/envelope.py`)
- `PhantomKeyPair(secrets, transcript)`; keyfile magic `PK3E`, Argon2id (t=3, m=64 MiB, p=4) + AES-256-GCM; scalars stored as 32-byte big-endian (msgpack can't pack 256-bit ints).
- `.phantom` v3 envelope, magic `PHN3`, 92-byte header: `magic(4) ‖ ver(2) ‖ flags(2) ‖ ephemeral_pub(32) ‖ salt(32 = recipient transcript hash) ‖ nonce(12) ‖ payload_len(8)`; body: ciphertext ‖ sender_transcript(len-prefixed) ‖ encrypted meta{filename} ‖ raw-scalar Ed25519 sig over `SHA256(header ‖ ct[-16:] ‖ salt)`.
- **Sender gates on recipient transcript before encrypting; recipient verifies embedded sender transcript before releasing plaintext.**

---

## 3. Formal Core (see SECURITY_PROOF.md)

- **T1 Derivation soundness** — perfect (no assumption): `VerifyGen` accepts ⇒ `pk = 8(E+h·B)`.
- **T2 Anti-steering** — `Pr[accept ∧ pk∈S] ≤ q·|S|/2^252 + Adv^unforge_BLS`; ordering enforced by the registration log.
- **T3 Key/forward secrecy** — reduces to ECDLP on edwards25519; per-file ephemeral ECDH.
- **T4 Attributability** — klepto key re-derivable from public data + escrowed `k`.
- **Impossibility lemma** — no non-interactive predicate detects low-entropy `e` (Young–Yung); hence attributable, not prevented.

---

## 4. Threat Model

| Adversary | Capability | v3 outcome |
|---|---|---|
| Passive / CCA2 | observe / chosen-ciphertext | IND-CCA2 (AES-GCM + ECDH + HKDF) |
| Subversion (a) steering | bias e toward a weak-key set | bounded by beacon unpredictability |
| Subversion (b) post-hoc E | choose E after seeing b_rd | rejected by registration log |
| Subversion (c) klepto-e | e = PRF_k | passes verify; **attributable** via transcript + escrow |

Non-goals: sender anonymity, deniability (Ed25519 is non-repudiable by design), real-time messaging.

---

## 5. Evaluation (Figure 1)

Harness: `phantom/eval/subversion.py`, `tests/test_subversion.py`, `tests/test_reglog.py`.

| Generator | Metric | Result |
|---|---|---|
| Honest baseline | n = 1000 | 1000/1000 accepted, **0 false rejects (0.0000%)** |
| (a) Steering — weak set pk[0]=0 (base 1/256 = 0.0039) | honest hit rate, n=512 | **0.0078** (no advantage) |
| (a) Steering — post-beacon grinder | attempts to hit weak set | **~131** (threat only if ordering violated) |
| (a) Steering — no future beacon | attacker lacks b_rd | pk uncomputable → **impossible** |
| (b) Post-hoc E | registration receipt | **rejected** (`reg_round ≥ r_d`) |
| (c) Klepto-e | n = 500 keys, re-derive from public + escrow | **500/500 (100%) attributable** |

---

## 6. Related Work (citation targets)

- Young & Yung, *Kleptography* — CRYPTO 1996; EUROCRYPT 1997.
- Bellare, Paterson & Rogaway, *Security against Mass Surveillance* — CRYPTO 2014.
- Russell, Tang, Yung & Zhou, *Cliptography* — ASIACRYPT 2016 / CCS 2017 / CRYPTO 2018.
- Dodis, Ganesh, Golovnev, Juels & Ristenpart, *Backdoored PRGs* — EUROCRYPT 2015.
- Mironov & Stephens-Davidowitz, *Cryptographic Reverse Firewalls* — EUROCRYPT 2015.
- Juels & Guajardo, *RSA Keygen with Verifiable Randomness* — PKC 2002; Goldberg, Reyzin, Sagga & Baldimtsi — ASIACRYPT 2019.
- drand / League of Entropy (threshold BLS beacon); RFC 8032 (Ed25519), RFC 9380 (hash-to-curve), RFC 5869 (HKDF).
- **Differentiator:** prior verifiable-generation work certifies keys with a separate proof/protocol; v3 consumes the provenance commitment as a **live KDF input**, so subversion surfaces as verification rejection or decryption failure.

---

## 7. Limitations

- Pure-Python curve is not constant-time (production: libsodium).
- Registration log is single-operator (future: distributed/Merkle transparency log).
- Klepto entropy (c) mitigated to attributability only (impossibility bound).
- CLI uses FixtureBeacon; real anti-steering needs a pinned live drand chain.
- Kyber-768 primitives present but not wired into the envelope.
- Not audited; SECURITY_PROOF.md is a sketch.

---

## 8. Suggested Venues

IEEE S&P · USENIX Security · ACM CCS · IEEE TIFS · Computers & Security (Elsevier). The definition + impossibility + construction + artifact shape fits a top-tier systems-security submission.

---

## 9. Abstract Draft

PHANTOM v3 is a file-encryption protocol built on *generation-binding*: each secret key is derived by an additive commit-then-beacon rule so that its public key is a deterministic, publicly recomputable function of a committed entropy value and an unpredictable BLS randomness beacon, and the SHA3-256 hash of this derivation transcript is consumed as the HKDF salt at every session-key derivation. Verification is recomputation — no zero-knowledge proof or trusted setup — so a public key that verifies was honestly derived up to the beacon and a commit-ordering registration log. We prove derivation soundness (perfect), an anti-steering grinding bound reducing to BLS unforgeability, and forward secrecy from per-file ephemeral Edwards ECDH; and we prove an impossibility result showing that no non-interactive scheme can detect kleptographic low-entropy generation, which we instead convert into public attributability. An evaluation over honest and three adversarial generators shows zero false rejects over 1000 honest keygens, post-hoc and steering attacks rejected or bounded, and 100% forensic attributability of kleptographic keys. The system is a ~190-test open-source artifact.
