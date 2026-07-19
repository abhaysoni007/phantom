# Generation-Binding KEM — Formal Definition

**Document ID:** PHANTOM-DEF-001
**Companion to:** SECURITY_PROOF.md (analysis), PAPER_DATA.md (data)

This document gives a game-based definition of a *generation-binding KEM* (GB-KEM),
the property PHANTOM v3 targets. It is written so a co-author can lift the games
and theorem statements directly into a paper. Notation: `λ` is the security
parameter; `negl` a negligible function; PPT = probabilistic polynomial time;
`a ← A` samples/assigns; `a ←$ S` samples uniformly from set `S`.

---

## 1. Syntax

A **beacon** `Bcn` is a stateful oracle producing, per round `r ∈ ℕ`, a value
`Bcn(r) ∈ {0,1}^*` that is (i) *verifiable* — a public predicate `BcnVer(pk_B, r, v)`
accepts iff `v = Bcn(r)` — and (ii) *unpredictable*: no PPT adversary given
`{Bcn(r') : r' ≤ t}` predicts `Bcn(r)` for any `r > t` with non-negligible
probability. (Instantiated by threshold BLS, e.g. drand.)

A **registration log** `Log` is an append-only oracle with a monotone counter
`clk`. `Log.register(c)` appends `c`, returns a receipt `ρ` binding `c` to the
current `clk`, and is *ordering-sound*: no PPT adversary obtains a receipt `ρ`
for `c` with stamped round `< t` after `clk` has passed `t`.

A **GB-KEM** is a tuple of PPT algorithms
`Π = (Setup, Gen, VerGen, Encaps, Decaps)`:

- `Setup(1^λ) → pp` — public parameters (group, hashes, `pk_B`, log key).
- `Gen(pp, Bcn, Log) → (pk, sk, T, ρ)` — produces a keypair, a public
  **transcript** `T` of derivation evidence, and a registration receipt `ρ`.
- `VerGen(pp, pk, T, ρ) → {0,1}` — public verification of generation.
- `Encaps(pp, pk, T) → (c, K)` — encapsulation to a *verified* recipient.
- `Decaps(pp, sk, c) → K` — decapsulation.

**Correctness.** For all honestly generated `(pk, sk, T, ρ)`:
`VerGen(pp, pk, T, ρ) = 1`, and for `(c,K) ← Encaps(pp, pk, T)`,
`Decaps(pp, sk, c) = K`.

---

## 2. Property I — Derivation Soundness

The transcript must *determine* the public key: no accepted transcript may be
consistent with a public key other than the one it recomputes.

**Game `DSound`(𝒜):**
1. `pp ← Setup(1^λ)`.
2. `(pk, T, ρ) ← 𝒜(pp, Bcn, Log)`.
3. 𝒜 wins if `VerGen(pp, pk, T, ρ) = 1` **and** `pk ≠ Φ(pp, T)`, where
   `Φ` is the deterministic public-key-recomputation function fixed by `Π`.

**Definition.** `Π` is *derivation-sound* if `Pr[𝒜 wins DSound] = 0` for all 𝒜.

> PHANTOM achieves this **perfectly**: `VerGen` computes `Φ(pp,T) = 8·(E+h·B)`
> and accepts iff it equals `pk`; the two are definitionally equal on acceptance.

---

## 3. Property II — Generation-Binding (anti-steering)

The adversary controls generation and wants a *verified* key inside a weak set
`S` declared before it learns the derive-round beacon. This captures steering
and post-hoc/retroactive commitment together.

**Game `GBind`_{S}(𝒜):** `S ⊆ 𝒦` fixed (non-adaptively w.r.t. round `r_d`).
1. `pp ← Setup(1^λ)`; give 𝒜 oracle access to `Bcn` and `Log`, but 𝒜 may **not**
   query `Bcn(r)` for `r ≥` its chosen `r_d` until after it commits (the beacon's
   unpredictability), and `Log` enforces monotone ordering.
2. `(pk, T, ρ) ← 𝒜^{Bcn,Log}(pp)`.
3. 𝒜 wins if `VerGen(pp, pk, T, ρ) = 1` **and** `pk ∈ S`.

**Definition.** `Π` is *(N,ε)-generation-binding* if for every `S` and PPT 𝒜
that registers at most `N` commitments under one identity within the window,
`Pr[𝒜 wins GBind_S] ≤ N·|S|/|𝒦| + ε`, where `ε ≤ Adv^{unforge}_{Bcn}(𝒜)`.

> **Correction (was `q·|S|/|𝒦|`).** The adversary's grinding budget is the
> **number of registered commitments `N`, not the round-window length `q`**: an
> attacker can register many distinct commitments in one round, wait for
> `Bcn(r_d)`, and keep whichever transcript lands in `S`. `Q_MAX` bounds `q`,
> not `N`. The correct bound is `N·|S|/|𝒦|`.
>
> The registration log turns this into a *feature*: because it is append-only
> and binds each registration to an identity, `N` is **publicly countable**, and
> a per-identity policy cap `N_MAX` (default 4) enforces `N ≤ N_MAX` for targeted
> grinding against a fixed identity. Sybil mass-grinding across fresh identities
> evades the per-identity cap but is **publicly auditable** in the log — grinding
> stops being invisible. Given the tweak `h = H(·‖Bcn(r_d)‖E)` binds `E`, `E` is
> registered before `r_d` (ordering), and `Bcn(r_d)` is unpredictable at commit
> time, each of the `N` tries is an independent draw of `pk` over the subgroup;
> the bound follows by a union bound over the `N` registrations plus the
> beacon-forgery term. (SECURITY_PROOF §3.)

---

## 4. Property III — Key Indistinguishability (for verified keys)

Standard KEM IND-CCA, restricted to keys that pass `VerGen` (the only keys an
honest sender encapsulates to).

**Game `IND-CCA`(𝒜):**
1. `pp ← Setup(1^λ)`; `(pk, sk, T, ρ) ← Gen`; require `VerGen(pk,T,ρ)=1`.
2. `(c*, K_0) ← Encaps(pp, pk, T)`; `K_1 ←$ 𝒦`; `b ←$ {0,1}`; give 𝒜 `(pk,T,c*,K_b)`
   and a `Decaps(sk,·)` oracle (except on `c*`).
3. 𝒜 outputs `b'`; advantage `= |Pr[b'=b] − 1/2|`.

**Definition.** `Π` is *IND-CCA* if the advantage is `negl(λ)`.

> PHANTOM: reduces to CDH/ECDLP on edwards25519 (key secrecy), AES-GCM AEAD,
> and HKDF PRF security, with the transcript hash as HKDF salt. Forward secrecy
> is the per-file ephemeral variant. (SECURITY_PROOF §4.)

---

## 5. Impossibility — the Boundary of the Definition

No GB-KEM can additionally guarantee *entropy* of the generator's secret input.

**Theorem (informal).** Let `Π` be any GB-KEM whose `VerGen` is a public
predicate of `(pk, T, ρ)`. There is a subverted `Gen*` that, on adversary key
`k`, outputs `(pk, T, ρ)` with `VerGen = 1` and `pk` fully predictable to the
holder of `k`, such that `(pk, T)` is computationally indistinguishable from an
honest run whenever the backdoored public-key marginal is (Young–Yung 1996).

**Proof idea.** `Gen*` samples `e = PRF_k(·)` and runs `Gen` honestly otherwise.
Every public value is honestly distributed conditioned on `pk`; the transcript
carries only public, recomputable data, so any distinguisher for `(pk,T)` is a
distinguisher for the backdoored key marginal. ∎

**Consequence — the honest claim.** A GB-KEM makes generation *evident and
verifiable up to the beacon and log*, and provides **attributability** of
kleptographic subversion (the transcript + escrowed `k` re-derive the key), but
it **cannot prevent** a generator that draws `e` with no entropy. Any scheme
claiming otherwise contradicts this theorem. This is the definitional boundary
PHANTOM deliberately sits at.

---

## 6. What PHANTOM Instantiates

| Definitional object | PHANTOM v3 |
|---|---|
| `Bcn`, `BcnVer` | drand / BLS12-381 (`VerifyingBeacon`) |
| `Log` | append-only monotone Ed25519 log (`reglog.py`) |
| `Φ` (recompute) | `8·(E + H(tag‖b_rd‖E)·B)` |
| Transcript `T` | `(suite, chain, r_c, r_d, commit, E_enc, E_sig, pk_enc, pk_sig)` |
| `Encaps`/`Decaps` | ephemeral Edwards ECDH + HKDF(salt = SHA3-256(T)) + AES-256-GCM |
| Property I | perfect (recomputation) |
| Property II | `N ≤ N_MAX=4` per identity (log-audited), `ε = Adv^unforge_BLS` |
| Property III | ECDLP + AES-GCM + HKDF |
| §5 boundary | klepto attributable, not prevented (eval: 500/500 attributable) |

**Open (for external formalization).** Machine-checked proofs of Properties I–III;
tight concrete bounds for Property II under the specific hash-to-`Z_L`;
a distributed-log model removing single-operator trust in `Log`.

---

## 7. Generality — GenBind[Group]

The construction is not specific to Curve25519. It is a **transform** `GenBind[G]`
parameterised by any group `G = (𝔾, B, n, c)` — generator `B`, scalar order `n`,
cofactor `c` — exposing a public recomputation map. The derivation is:

```
E = e·B ;  h = H(tag‖beacon‖E) mod n ;  x = c·(e+h) mod n ;  pk = c·(E + h·B)
```

and `VerGen` recomputes `pk = c·(E + h·B)` from public `(E, beacon)`.

**Theorem (interface-level soundness & binding).** For every group `G` in the
class, `GenBind[G]` satisfies Property I (perfectly) and Property II (with the
same `N·|S|/n + Adv^unforge_Bcn` bound), because both proofs use only the group
axioms and the recomputation identity `c·(E+h·B) = (c·(e+h))·B`, never a curve-
specific fact. Property III inherits the KEM security of `G`.

**Two instantiated instances** (both pass the identical parametrised test suite):

| Instance | Form | Field | Cofactor `c` | Reference-checked |
|---|---|---|---|---|
| `Ed25519Group` | twisted Edwards | `2^255−19` | 8 | RFC 8032 basepoint + std Ed25519 verifier |
| `P256Group` | short Weierstrass | secp256r1 prime | 1 | base-point mul vs `cryptography` lib |

Two working instances across different curve forms, fields, and cofactors
establish `GenBind` as a **transform**, not a single scheme.

**Boundary (named, not hidden).** The transform requires a *cheap algebraic*
recomputation map. Lattice KEMs (ML-KEM / Kyber) have no such map — their public
keys are not `c·(E+h·B)` for a public tweak — so they are **out of scope for
direct binding** and instead bind transitively via a `GenBind`-bound signing key
that certifies the lattice public key. Characterising the exact class of
directly-bindable KEMs is itself a contribution.
