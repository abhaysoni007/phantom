# PHANTOM v3 — Security Analysis

**Document ID:** PHANTOM-SEC-003
**Version:** 3.0
**Supersedes:** PHANTOM-SEC-001 (v1, biography/NIST-detection scheme — retired)

> This is a proof **sketch** for a research prototype, not an audited proof. It states the generation-binding definition, the properties that reduce to standard assumptions, and — critically — an impossibility result bounding what any such scheme can achieve.

---

## 0. What Changed From v1

The v1 document argued that a "prime biography" (NIST entropy scores, Hamming weight) made backdoored RNGs detectable. That argument is **withdrawn**: the attested prime was never used in key material, and statistical detection of subverted generators is refuted by Young–Yung (1996) and Bellare–Paterson–Rogaway (2014). v3 replaces *detection* with *verifiable derivation* and makes an honest, bounded claim.

---

## 1. Primitive: Generation-Binding KEM

Let `B` be the edwards25519 basepoint, `L` its prime order, `H` a hash to `Z_L`, and `Beacon` a public randomness beacon whose round values are unforgeable (BLS12-381 signatures under a pinned key) and unpredictable before publication.

**Derivation** (per domain tag `t`, at derive round `r_d`, with `b = Beacon(r_d)`):

```text
e ← Z_L ;  E = e·B ;  h = H("PHANTOM/v3/tweak" ‖ t ‖ b ‖ E) mod L
x = 8·(e + h) mod L ;  pk = 8·(E + h·B)
```

**VerifyGen(E, b, t, pk)** recomputes `8·(E + h·B)` and accepts iff it equals `pk` and `E` is not small-order.

A **transcript** commits `(suite, chain, r_c, r_d, commit, E_enc, E_sig, pk_enc, pk_sig)` where `commit = SHA3-256(suite ‖ E_enc ‖ E_sig ‖ Beacon(r_c))`. Its SHA3-256 hash is the HKDF salt at every encryption.

---

## 2. Theorem 1 — Derivation Soundness (perfect)

**Claim.** `Pr[ VerifyGen(E,b,t,pk)=1 ∧ pk ≠ 8·(E+h·B) ] = 0`.

**Proof.** VerifyGen computes `8·(E+h·B)` from its inputs and compares for equality; acceptance is definitionally the equality. No computational assumption is used. ∎

Consequence: the public key is a deterministic function of public evidence. An adversary's only freedom is the choice of `E` (equivalently `e`) — and, via the tweak, `E` must be fixed *before* `b = Beacon(r_d)` is known to influence `pk`.

---

## 3. Theorem 2 — Anti-Steering (grinding bound)

**Setup.** A weak-key target set `S ⊆ G` is fixed before round `r_d`. An adversary wants a verifying transcript with `pk_enc ∈ S`.

**Claim.** For any PPT adversary that fixes `E` before `Beacon(r_d)` is published,

```text
Pr[ VerifyGen accepts ∧ pk_enc ∈ S ] ≤ N·|S|/2^252 + Adv^unforge_BLS(𝒜)
```

where `N` is the number of commitments the adversary registers under one
identity within the window (transcript-visible via the append-only log, and
policy-capped at `N_MAX`, default 4).

**Correction of an earlier statement.** A previous draft wrote the bound as
`q·|S|/2^252` with `q = r_d − r_c`. That is wrong: the adversary's budget is the
number of *registered commitments* `N`, not the round-window length. Nothing
prevents registering many distinct commits in a single round, waiting for `b`,
and keeping the best; `Q_MAX` caps `q`, not `N`. The corrected budget is `N`.

**Proof sketch.** Because the tweak binds `E` and `E` is fixed before `b` is drawn, `h = H(·‖b‖E)` is (modeling `H` as a random oracle) uniform and independent of the adversary's choice of `E`; hence `pk = 8(E+h·B)` is uniform over the prime-order subgroup and `Pr[pk∈S] = |S|/2^252` per registered candidate. The adversary registers at most `N` committed candidates before `b` exists; a union bound gives `N·|S|/2^252`. Exceeding this requires predicting `b` before publication, i.e. forging/anticipating the BLS beacon, bounded by `Adv^unforge_BLS`. ∎

**Why the correction strengthens the result.** Because every registration is an append-only, identity-bound log entry, `N` is *publicly countable*. Targeted grinding against a fixed identity is capped at `N_MAX`; Sybil grinding across fresh identities evades the per-identity cap but leaves an equal number of public log entries. Grinding is therefore either bounded (targeted) or auditable (Sybil) — never invisible.

**Ordering enforcement.** "`E` fixed before `Beacon(r_d)`" is not self-evident from the beacon alone — it requires the **registration log**: an append-only, monotonic, signed log stamps `commit` with its current round, and verification requires a receipt with `reg_round < r_d`. Once the log clock passes `r_d`, no such receipt can be issued, so a retroactive adversary cannot manufacture the ordering. Residual trust: the honest, append-only operation of the log (v1 single operator; distributed/Merkle audit is future work).

---

## 4. Theorem 3 — Key Secrecy & Forward Secrecy

**Key secrecy.** With `e` uniform in `Z_L`, `x = 8(e+h) mod L` is uniform over the cofactor-cleared prime-order subgroup; the KEM's IND-CPA security reduces to CDH/ECDLP on edwards25519 unchanged.

**Forward secrecy.** Each file uses a fresh ephemeral scalar `eph`, `eph_pub = eph·B`, session key `HKDF(eph·pk_enc, salt = transcript_hash)`; `eph` is discarded. Recovering a past session key from a later compromise of the recipient's long-term `x_enc` requires computing `eph·pk_enc` from `(x_enc, eph_pub)` without `eph`, i.e. solving ECDLP. ∎

**Confidentiality of payload (explicit hybrid).** Let `Adv^{ind-cca2}_Π(𝒜)` be the adversary's advantage against a single-recipient envelope. We bound it by a game sequence:

```text
Game 0  Real IND-CCA2 game.                                   Adv = Adv^{ind-cca2}_Π(𝒜)
Game 1  Replace the ephemeral ECDH secret eph·pk_enc with a
        uniform group element.                                |Adv1 − Adv0| ≤ Adv^{cdh}_{Curve25519}(ℬ1)
Game 2  Replace HKDF-SHA256(·, salt=transcript_hash) output
        with a uniform 32-byte key.                           |Adv2 − Adv1| ≤ Adv^{prf}_{HKDF}(ℬ2)
Game 3  Replace the AES-256-GCM ciphertext with the encryption
        of a random message of equal length.                  |Adv3 − Adv2| ≤ Adv^{ae}_{AES-GCM}(ℬ3)
Game 3  Challenge is independent of the plaintext bit.        Adv3 = 0
```

Summing the hops:

```text
Adv^{ind-cca2}_Π(𝒜) ≤ Adv^{cdh}_{Curve25519}(ℬ1) + Adv^{prf}_{HKDF}(ℬ2) + Adv^{ae}_{AES-GCM}(ℬ3)
```

with the `ℬ_i` running in time `≈ time(𝒜)` plus `O(q_D)` per decryption-oracle query (each answered by the AES-GCM decryption of Game i). The reduction loss is additive in three standard terms and independent of the number of files (the transcript-hash salt domain-separates each recipient's key schedule, so a multi-recipient/multi-file bound multiplies only the AEAD term by the number of ciphertexts). ∎

---

## 5. Theorem 4 — Attributability of Klepto Subversion

**Claim.** For a generator using `e = PRF_k(·)`, any party holding `k` recovers `x` from the public transcript alone: `x = 8·(e + H(t‖b‖E)) mod L` with `e = PRF_k(·)` and `b = Beacon(r_d)` public.

**Proof.** All of `E`, `r_d`, `t` are public; `b` is a public beacon value; `k` yields `e`; the derivation is then a public computation. ∎

This is *attributability*, not prevention (see §6).

---

## 6. Impossibility — What Generation-Binding Cannot Do

**Lemma (no non-interactive detection of low-entropy `e`).** For any verification predicate `V(pk, T)` computed from public data, a subverted generator that picks a backdoored `pk_b` and then produces the honestly-distributed transcript conditioned on `pk_b` yields `(pk_b, T_b) ≈_c (pk_h, T_h)` whenever the backdoored public-key marginal is indistinguishable from honest (Young–Yung). Hence no `V` separates them with non-negligible advantage.

**Consequence.** PHANTOM v3 does **not** claim to prevent kleptographic entropy. It confines the adversary to case (c) of the threat model and converts that case into a *non-repudiable, publicly attributable* record. The honest one-line claim: **key-generation subversion is made evident and attributable, never trusted away — and, for steering and post-hoc commitment, prevented under beacon unforgeability and log ordering.**

---

## 7. Open Problems

1. **Formal definition & reduction.** A game-based "generation-binding KEM" definition with the impossibility lemma as a lower bound and Theorems 1–3 as the achievability half — for external review.
2. **Distributed registration log.** Gossip + Merkle inclusion proofs; remove single-operator trust.
3. **Constant-time curve.** Current edwards25519 is pure-Python (non-constant-time); route DH through libsodium.
4. **Post-quantum.** Bind a Kyber-768 hybrid into the envelope; a direct generation-binding proof for lattice keygen is open (Keccak arithmetization).
5. **External audit.** This is a sketch, not an audit.
