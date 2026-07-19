# ⬡ PHANTOM v3

**Generation-Binding Encryption — key-generation subversion made evident, not trusted away.**

> Every session key is cryptographically bound to a *publicly recomputable proof of how its key material was generated.* Tamper with generation and the public key no longer recomputes, or the ciphertext no longer decrypts. Honest key generation stops being an unobservable assumption and becomes a checkable property of the ciphertext.

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests](https://img.shields.io/badge/tests-190%20passing-brightgreen)
![Curve](https://img.shields.io/badge/curve-edwards25519-orange)
![Beacon](https://img.shields.io/badge/beacon-drand%20BLS12--381-purple)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-research%20prototype-yellow)

---

> **⚠️ This is a v3 rewrite. The old design was demolished on purpose.**
>
> Earlier PHANTOM attached a "prime biography" (NIST entropy scores, Hamming weight) to keys and claimed it *detected* backdoored RNGs. That design was **unsound**: the attested prime was never used in key material, and statistical "detection" is refuted by kleptography (Young–Yung 1996) and algorithm-substitution attacks (Bellare–Paterson–Rogaway 2014). v3 replaces detection-by-testing with **verifiable derivation**. The old code lives in [`legacy/`](legacy/) for reference only.

---

## Table of Contents

1. [The Idea](#the-idea)
2. [Why the Old Approach Failed](#why-the-old-approach-failed)
3. [The Construction](#the-construction)
4. [Security Properties](#security-properties)
5. [Threat Model & Scope Theorem](#threat-model--scope-theorem)
6. [Evaluation (Figure 1)](#evaluation-figure-1)
7. [Architecture](#architecture)
8. [The `.phantom` v3 Envelope](#the-phantom-v3-envelope)
9. [Quick Start](#quick-start)
10. [CLI](#cli)
11. [Testing](#testing)
12. [Related Work](#related-work)
13. [Limitations](#limitations)
14. [Roadmap](#roadmap)
15. [License](#license)

---

## The Idea

A public key is normally a black box: you trust it was generated with good randomness, but nothing about the key lets you *check* that. A subverted generator (biased RNG, kleptographic trapdoor, or steering into a weak-key class) produces a key that looks fine and no protocol layer ever questions it — the [Dual_EC_DRBG](https://en.wikipedia.org/wiki/Dual_EC_DRBG) pattern.

PHANTOM v3 makes generation **verifiable**. A keypair is defined by a *transcript* of public derivation evidence, and the secret key is derived so that the public key is a deterministic, recomputable function of that evidence plus a public randomness beacon:

```text
e   ← Z_L                              secret entropy scalar (local)
E   =  e · B                           entropy commitment (public)
h   =  H(tag ‖ b_rd ‖ E) mod L          public tweak from the beacon round r_d
x   =  8 · (e + h) mod L                 derived secret scalar
pk  =  8 · (E + h · B)  =  x · B          public key — recomputable from (E, b_rd)
```

Anyone holding `(E, beacon)` recomputes `pk` and checks it. **Verification is recomputation** — no zero-knowledge proof, no SNARK, no trusted setup, zero extra proof bytes. The transcript's SHA3-256 hash is then used as the **HKDF salt** at every encryption, so a session key is only derivable under a key whose generation transcript is intact.

---

## Why the Old Approach Failed

| v1 (demolished) | v3 |
|---|---|
| Attested a "biography prime" never used in any key | Derives the *actual* X25519/Ed25519-class scalars |
| "Detects" backdoors via NIST entropy score | Detection-by-testing is provably insufficient (BPR14) → replaced |
| Self-reported metadata (a subverted generator lies consistently) | Publicly *recomputable* evidence — verification is a cryptographic fact |
| Claimed to *prevent* backdoors | Claims subversion is **evident and attributable**, never "prevented" (scope theorem) |

---

## The Construction

**Derivation** ([derive.py](phantom/core/provenance/derive.py)). Additive commit-then-beacon over edwards25519. The tweak `h = H(tag ‖ b_rd ‖ E)` is length-prefixed and **binds `E`** — without this an attacker who sees `h` forges `E = x_target·B − h·B` and steers the key. Guards reject small-order / non-canonical `E` and a zero derived scalar.

**Two domain-separated keys per identity:** an encryption key (`tag=enc`, Edwards ECDH) and a signing key (`tag=sig`, raw-scalar Ed25519). The raw-scalar signature is **byte-compatible with RFC 8032** — a standard Ed25519 verifier accepts it (this is the golden interoperability test, and it validates the entire pure-Python curve implementation against a reference).

**Transcript** ([transcript.py](phantom/core/provenance/transcript.py)) — replaces the old biography:

| Field | Meaning |
|---|---|
| `suite_id`, `chain_id` | protocol + beacon chain identifiers |
| `r_c`, `r_d` | commit / derive beacon rounds (grinding window) |
| `commit` | `SHA3-256(suite ‖ E_enc ‖ E_sig ‖ b_rc)` — binds `E` to the commit round |
| `E_enc`, `E_sig` | entropy commitments |
| `pk_enc`, `pk_sig` | derived public keys (recomputable) |

`transcript_hash = SHA3-256(canonical_msgpack(T))` — **ints and bytes only, never floats** (float rounding was a canonicalization landmine in v1). This hash is the live HKDF salt.

**Verifiable beacon** ([drand.py](phantom/core/provenance/drand.py)). `VerifyingBeacon` returns a round's randomness only after checking a real **BLS12-381** signature (via `py_ecc`, G2Basic ciphersuite — drand's default-chain family) against a pinned public key. This gives the unpredictability anti-steering needs: a future round's value cannot be known at commit time. A deterministic `FixtureBeacon` is provided for offline tests/CLI.

**Registration log** ([reglog.py](phantom/core/provenance/reglog.py)). The beacon proves `E` was fixed *after* `r_c`; the append-only, monotonic, Ed25519-signed log proves it was fixed *before* `r_d`. A transcript is accepted only with a receipt whose `reg_round < r_d`. Once the log's clock passes `r_d` it can never issue such a receipt — closing the post-hoc-steering gap.

---

## Security Properties

| Property | Mechanism | Reduces to |
|---|---|---|
| Derivation soundness | `pk` recomputation | **perfect** (no assumption) |
| Anti-steering (grinding bound) | beacon unpredictability + registration ordering | BLS unforgeability (BLS12-381) |
| Confidentiality | AES-256-GCM, HKDF-SHA256(salt = transcript hash) | AES-GCM IND-CCA2 + HKDF PRF |
| Forward secrecy | per-file ephemeral Edwards ECDH | ECDLP on Curve25519 |
| Authenticity / non-repudiation | raw-scalar Ed25519 (sender transcript verified) | Ed25519 SUF-CMA |
| Chunk-order integrity | per-chunk AAD `index‖total` | AES-GCM AEAD |
| Attributability of subversion | transcript is a public, non-repudiable record | — (see scope theorem) |

---

## Threat Model & Scope Theorem

**Adversaries:** passive (observes traffic), active (CCA2), and **subversion** (controls key generation — biased RNG, steering, klepto trapdoor).

**What generation-binding stops:**
- **(a) Steering** a key into a pre-declared weak class — bounded by beacon unpredictability.
- **(b) Post-hoc / retroactive** commitment — rejected by the registration log (`reg_round < r_d`).

**What it provably cannot stop (stated honestly):**
- **(c) Kleptographic entropy** `e = PRF_attacker(k)`. An attacker who knows `k` recovers the key from public data. **No non-interactive scheme can prove `e` has entropy** (follows from Young–Yung indistinguishability). What v3 adds here is **attributability**: the transcript is non-repudiable forensic evidence, and given the escrowed `k` the key is deterministically re-derivable — subversion becomes *evident after the fact*, not silently absorbed.

> The honest claim is **evident and attributable, never prevented.** A scheme that claimed to prevent (c) would be refuted on sight.

---

## Evaluation (Figure 1)

Subversion harness ([subversion.py](phantom/eval/subversion.py), [test_subversion.py](phantom/tests/test_subversion.py), [test_reglog.py](phantom/tests/test_reglog.py)):

| Generator | Result |
|---|---|
| **Honest baseline** (n=1000) | 1000/1000 accepted, **0 false rejects (0.0000%)** |
| **(a) Steering** — weak set = pk first byte 0 (base rate 1/256 = 0.0039) | honest hit rate **0.0078** (no advantage); a post-beacon grinder steers in **~131 attempts**, but **without `b_rd` published, pk is uncomputable → steering impossible** |
| **(b) Post-hoc E** | **rejected** — no registration receipt with `reg_round < r_d` |
| **(c) Klepto-e** (n=500 keys) | passes verification (expected) **but 500/500 secret scalars re-derived from public data** given escrowed key — 100% attributable |

---

## Architecture

```text
phantom/
├── core/
│   ├── provenance/            # the v3 security core
│   │   ├── ed25519.py         # pure-Python edwards25519 (RFC 8032 verified)
│   │   ├── derive.py          # additive commit-then-beacon derivation
│   │   ├── sign.py            # raw-scalar Ed25519 (std-verifier compatible) + ECDH
│   │   ├── transcript.py      # Transcript + SHA3-256 hash (HKDF salt)
│   │   ├── beacon.py          # FixtureBeacon + grinding window Q_MAX
│   │   ├── drand.py           # VerifyingBeacon (BLS12-381 via py_ecc)
│   │   └── reglog.py          # append-only monotonic registration log
│   ├── crypto/
│   │   ├── keys.py            # PhantomKeyPair (secrets + transcript); Argon2id keyfile
│   │   ├── encrypt.py         # AES-256-GCM authenticated chunks
│   │   └── kdf.py             # HKDF-SHA256 (salt = transcript hash)
│   └── protocol/
│       ├── handshake.py       # per-file ephemeral Edwards ECDH (forward secrecy)
│       ├── verify.py          # recomputation gate
│       └── envelope.py        # .phantom v3 format ("PHN3"), sender-side gating
├── eval/subversion.py         # Figure-1 harness
├── cli/phantom.py             # v3 CLI
└── tests/                     # ~190 tests
legacy/                        # demolished v1 (reference only, not on the security path)
```

---

## The `.phantom` v3 Envelope

Magic `PHN3`, version 3 ([envelope.py](phantom/core/protocol/envelope.py)):

```text
Header (92 B):  magic(4) ‖ version(2) ‖ flags(2) ‖ ephemeral_pub(32)
                ‖ salt(32 = recipient transcript hash) ‖ nonce(12) ‖ payload_len(8)
Body:           ciphertext(payload_len)                     AES-256-GCM(session_key)
                ‖ sender_transcript_len(4) ‖ sender_transcript
                ‖ meta_nonce(12) ‖ meta_len(4) ‖ meta_ct    encrypted {filename?}
                ‖ signature(64)                             raw-scalar Ed25519
```

Session key = `HKDF-SHA256(ECDH(ephemeral, recipient_pk_enc), salt = recipient transcript hash)`. The **sender gates on the recipient's transcript before encrypting**, and the recipient verifies the embedded sender transcript before releasing plaintext — subversion is refused, not silently tolerated.

---

## Quick Start

```bash
git clone https://github.com/abhaysoni007/phantom
cd phantom
pip install -r requirements.txt        # includes py_ecc for BLS beacon verification
pytest -m "not slow and not stress"    # ~183 fast tests
```

Requirements: Python ≥ 3.11 · `cryptography` · `msgpack` · `py_ecc` (BLS12-381) · `argon2-cffi` · `click` · `fastapi`/`uvicorn` (minimal health API only in v3).

---

## CLI

The CLI uses an offline `FixtureBeacon` so it runs without network (production pins a real drand chain).

```bash
# Generate generation-bound keypairs (passphrase required, Argon2id-encrypted)
phantom keygen --out alice.phantom-key --passphrase alicepass123
phantom keygen --out bob.phantom-key   --passphrase bobpass123
#   keygen prints pk_sig — the identity key a recipient needs to verify the sender

# Encrypt (needs both keys; sender-side gating verifies the recipient transcript)
phantom encrypt secret.txt \
  --key bob.phantom-key --key-pass bobpass123 \
  --sender-key alice.phantom-key --sender-pass alicepass123

# Decrypt (recipient key + sender's pk_sig hex)
phantom decrypt secret.txt.phantom \
  --key bob.phantom-key --key-pass bobpass123 --sender-pub <alice_pk_sig_hex>

# Inspect a key's transcript / verify it recomputes from the beacon
phantom inspect bob.phantom-key --key-pass bobpass123
phantom verify-key bob.phantom-key --key-pass bobpass123
```

---

## Testing

```bash
pytest -m "not slow and not stress"    # fast subset
pytest                                 # full suite (BLS + 10 MB stress)
pytest phantom/tests/test_subversion.py phantom/tests/test_reglog.py   # Figure 1
```

**~190 tests, all green.** Highlights: derivation soundness + guards, raw-scalar Ed25519 verified under the *standard* library, real BLS beacon verification, the three-attacker subversion evaluation, and end-to-end v3 envelope roundtrip. The 4 skips are Kyber (liboqs) tests.

---

## Related Work

The v3 design sits in the **subversion-resistant / cliptographic** literature:

- **Young & Yung**, *Kleptography* (CRYPTO 1996; EUROCRYPT 1997) — backdoored keygen can be made statistically indistinguishable. Motivates why v3 does *not* claim to catch (c).
- **Bellare, Paterson & Rogaway**, *Security against Mass Surveillance* (CRYPTO 2014) — algorithm-substitution attacks; detection-by-testing is insufficient.
- **Russell, Tang, Yung & Zhou**, *Cliptography* (ASIACRYPT 2016; CCS 2017; CRYPTO 2018) — the watchdog model for testing subverted components.
- **Dodis, Ganesh, Golovnev, Juels & Ristenpart**, *Backdoored PRGs* (EUROCRYPT 2015) — immunization vs testing.
- **Mironov & Stephens-Davidowitz**, *Cryptographic Reverse Firewalls* (EUROCRYPT 2015) — active sanitization; a stronger, different mechanism.
- **Juels & Guajardo**, *RSA Key Generation with Verifiable Randomness* (PKC 2002); **Goldberg, Reyzin, Sagga & Baldimtsi** (ASIACRYPT 2019) — verifiable/certified generation; closest constructive prior art. v3's differentiator: the provenance commitment is a **live KDF input**, not a separate certificate.
- **drand / League of Entropy** — the public BLS randomness beacon; **RFC 8032** (Ed25519), **RFC 9380** (hash-to-curve), **RFC 5869** (HKDF).

---

## Limitations

- **Pure-Python edwards25519 is not constant-time** — fine for keygen/verification (public or one-shot inputs); a libsodium-backed constant-time path (`crypto_scalarmult_ed25519_noclamp`) is the intended production route.
- **Registration log is single-operator** — v1 is one signed, append-only, monotonic log. Distributed gossip and Merkle inclusion proofs (a transparency-log deployment) are future work.
- **Kleptographic entropy (c) is out of scope** by the scope theorem — mitigated only to *attributability*, not prevention.
- **CLI uses an offline FixtureBeacon** for reproducibility; real anti-steering requires pinning a live drand chain via `VerifyingBeacon`.
- **Post-quantum**: Kyber-768 primitives exist ([pqc.py](phantom/core/crypto/pqc.py)) but are not yet wired into the v3 envelope.
- **Not audited.** Research prototype; `SECURITY_PROOF.md` is a proof sketch.

---

## Roadmap

- [ ] Wire a live drand chain into the CLI / a thin v3 API
- [ ] Distributed / Merkle-audited registration log (transparency-log deployment)
- [ ] Constant-time curve backend (libsodium)
- [ ] Kyber-768 hybrid in the envelope
- [ ] Formalize the generation-binding definition + impossibility lemma for external review
- [ ] External cryptographic audit

---

## License

MIT — see [LICENSE](LICENSE).

> **Disclaimer:** PHANTOM is a research prototype exploring generation-binding encryption. It has not been audited and must not protect production data without one.
