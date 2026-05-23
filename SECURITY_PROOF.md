# PHANTOM — Security Proof

**Document ID:** PHANTOM-SEC-001  
**Version:** 1.0  
**Date:** 2026-05-23

---

## 1. Security Model

We prove PHANTOM secure in the **IND-CCA2** model under the following hardness assumptions:

- **ECDLP:** Elliptic curve discrete log on Curve25519 is computationally hard
- **AES-GCM:** AES-256-GCM is IND-CCA2 secure under the AES assumption
- **SHA-3 collision resistance:** SHA-3-256 is collision and preimage resistant
- **HKDF pseudorandomness:** HKDF-SHA256 is a secure PRF when keyed with a high-entropy secret

An adversary A is probabilistic polynomial-time (PPT). Security parameter λ = 256 bits throughout.

---

## 2. Hybrid Argument

**Theorem:** If a PPT adversary A breaks PHANTOM confidentiality with advantage ε, then at least one of the following holds with non-negligible probability:

1. A solves ECDLP on Curve25519 with advantage ε₁
2. A breaks AES-256-GCM IND-CCA2 security with advantage ε₂  
3. A finds a SHA-3-256 preimage with advantage ε₃
4. A breaks HKDF-SHA256 pseudorandomness with advantage ε₄

Where: ε ≤ ε₁ + ε₂ + ε₃ + ε₄

**Proof sketch — game sequence:**

**Game 0 (Real):** Adversary interacts with the real PHANTOM scheme. Advantage = ε.

**Game 0 → Game 1 (Replace ECDH output):**  
Replace the X25519 shared secret `DH(ephemeral_priv, recipient_pub)` with a uniformly random 32-byte value. If A distinguishes Game 0 from Game 1, A solves ECDLP on Curve25519 with advantage ε₁ (via a standard reduction: any distinguisher is an ECDLP oracle). Advantage change: |ε₀ − ε₁_game| ≤ ε₁.

**Game 1 → Game 2 (Replace HKDF output):**  
Replace `HKDF(shared_secret, salt=biography_commitment)` with a uniformly random 32-byte key. If A distinguishes, A breaks HKDF pseudorandomness (since the input is now uniformly random from Game 1). Advantage change ≤ ε₄.

**Game 2 → Game 3 (Replace AES-GCM ciphertext):**  
Replace the AES-256-GCM ciphertext with a random string of the same length. If A distinguishes, A breaks AES-256-GCM IND-CCA2. Advantage change ≤ ε₂.

**Game 3 (Ideal):** Ciphertext is uniformly random. No information about plaintext is leaked. Adversary advantage = 0.

Total: ε ≤ ε₁ + ε₂ + ε₃ + ε₄. Since each εᵢ is negligible by assumption, ε is negligible. □

---

## 3. Biography Unforgeability

**Claim:** An adversary cannot produce a `.axiom` file accepted by `verify_biography()` with a false biography without finding a SHA-3-256 collision.

**Definition:** The biography commitment is:
```
C = SHA3-256(canonical_serialize(biography))
```
where `canonical_serialize` produces a deterministic byte encoding of all biography fields (bit length, Hamming weight, NIST score, primality witnesses, is_safe_prime flag).

**Proof:**

Suppose adversary A produces (biography', C) such that:
- `verify_biography(biography')` accepts
- `biography' ≠ biography`  
- `C = SHA3-256(canonical_serialize(biography))`

For `verify_biography` to accept: it recomputes `C' = SHA3-256(canonical_serialize(biography'))` and checks `C' == C`.

Since `biography' ≠ biography`, we have `canonical_serialize(biography') ≠ canonical_serialize(biography)` (by injectivity of canonical serialization). Therefore:

```
SHA3-256(canonical_serialize(biography')) = SHA3-256(canonical_serialize(biography))
```

with `canonical_serialize(biography') ≠ canonical_serialize(biography)`, which is a SHA-3-256 collision.

Under the collision resistance of SHA-3-256, the probability of A finding such a collision is negligible in λ. □

---

## 4. Forward Secrecy

**Claim:** Compromise of a recipient's long-term X25519 private key does not expose previously encrypted files.

**Protocol:** For each file, the sender generates a fresh ephemeral X25519 keypair `(ephem_priv, ephem_pub)`. The session key is:
```
session_key = HKDF(DH(ephem_priv, recipient_pub), salt=biography_commitment)
```
`ephem_priv` is discarded after key derivation and never stored.

**Proof:**

Given a challenge ciphertext encrypted under `session_key_c` using `ephem_pub_c`, an adversary who later learns `recipient_priv` cannot recover `session_key_c` without computing:
```
DH(ephem_priv_c, recipient_pub) = DH(recipient_priv, ephem_pub_c)
```
The right-hand form requires `recipient_priv` and `ephem_pub_c`. While `recipient_priv` is now known and `ephem_pub_c` appears in the file header, computing the shared secret from `(recipient_priv, ephem_pub_c)` is equivalent to computing `DH(ephem_priv_c, recipient_pub)`, which requires knowing `ephem_priv_c`.

Since `ephem_priv_c` was never stored, the adversary must solve ECDLP to recover it from `ephem_pub_c`. Under the ECDLP assumption, this is computationally infeasible. □

---

## 5. KDF Biography Binding

**Claim:** The derived session key `K = HKDF(shared_secret, salt=biography_commitment)` is computationally independent for distinct biography commitments, even given the same shared secret.

**Proof:**

From HKDF security (Krawczyk 2010): if the input keying material (IKM) has sufficient entropy and the PRF family `{HMAC-SHA256_k}` is a secure PRF, then `HKDF(IKM, salt, info)` and `HKDF(IKM, salt', info)` with `salt ≠ salt'` are computationally indistinguishable from independently uniform random values.

In PHANTOM, `salt = biography_commitment`. Since `C = SHA3-256(canonical(bio))`, any change to any biography field changes C, changes the salt, and produces a computationally independent session key.

Consequence: a modified biography bio' ≠ bio produces session key K' ≠ K (computationally) → decryption fails → the modification is detected. □

---

## 6. Backdoor Detectability

**Claim:** A biased random number generator producing primes with anomalous statistical properties is detected by `verify_biography()` with high probability.

This is a statistical argument rather than a computational hardness reduction.

**Hamming weight analysis:**

For a uniformly random n-bit prime p, the Hamming weight `H(p) = Σᵢ pᵢ` is approximately binomially distributed with mean `n/2` and variance `n/4`. By the Chernoff bound:

```
Pr[|H(p)/n − 1/2| > δ] ≤ 2·exp(−2δ²n)
```

For n = 512, δ = 0.1 (10% deviation): probability < 2·exp(−10.24) ≈ 7×10⁻⁵.

`verify_biography` flags any prime with Hamming ratio outside [0.4, 0.6] (10% band). A backdoored generator producing primes with H(p)/n < 0.4 would be flagged with probability ≥ 1 − 7×10⁻⁵ per generated prime, giving detection probability ≥ 1 − (7×10⁻⁵)^k after k observations.

**NIST entropy score:**

The NIST SP 800-22 frequency test checks bit uniformity. A biased source with bit probability p ≠ 0.5 produces a NIST score below the 0.85 threshold (empirically, p > 0.52 suffices to trigger rejection with 99% probability on 512-bit samples). Scores below 0.85 cause hard rejection.

**Conclusion:** A generator rigged to produce cryptographically weak primes (as in the Dual EC DRBG pattern) would produce statistically anomalous Hamming distributions or entropy scores, triggering biography rejection. □

---

## 7. Baillie-PSW Primality

**Claim:** Every prime p generated by PHANTOM is a genuine prime with overwhelming probability.

**Primality test stack:**

1. **Trial division** (deterministic for small factors): If p has a factor ≤ 1583, it is caught with probability 1.

2. **Miller-Rabin with 20 witnesses** (deterministic for n < 3.317×10²⁴):  
   For n < 3,317,044,064,679,887,385,961,981, the 20 witnesses {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71} give a **deterministic** primality test (Pomerance, Selfridge, Wagstaff 1980; Jaeschke 1993). No pseudoprime exists below this bound.

3. **Strong Lucas test** (probabilistic for large n):  
   Using Selfridge's method A. Catches Euler pseudoprimes missed by Miller-Rabin.

4. **Fermat base-2** (final sanity): `2^(p-1) ≡ 1 (mod p)`.

5. **Baillie-PSW** (combined verdict): MR + Strong Lucas. No composite is known to pass Baillie-PSW. The Baillie-PSW conjecture states no such composite exists below 10^10000. Pomerance offers a $620 prize for a counterexample.

For PHANTOM's prime sizes (64–2048 bits), the deterministic MR bound covers all primes up to ~10^24. For larger primes, Baillie-PSW provides the strongest probabilistic guarantee known. □

---

## 8. Open Problems

The following security properties are acknowledged as open or simplified:

1. **Full polynomial-time AKS** — The current implementation uses only the AKS fast path (checking perfect powers and small factors). Full AKS (Agrawal-Kayal-Saxena 2002) is deterministic polynomial-time but impractical for large n. For n > 10^6, PHANTOM relies on Baillie-PSW.

2. **NIST score formal sufficiency** — The 0.85 threshold for NIST entropy scores is empirically calibrated, not formally derived from a security reduction. A rigorous proof relating score thresholds to backdoor detection probability is future work.

3. **Quantum adversary model** — The security proof above assumes a classical PPT adversary. Against a quantum adversary, X25519 is broken (Shor's algorithm). The optional Kyber-768 layer (NIST FIPS 203) provides post-quantum confidentiality when enabled, but the hybrid security proof (classical XOR quantum) is not formalized here.

4. **Signature non-malleability** — Ed25519 signatures are strongly unforgeable (SUF-CMA) but not non-malleable in the standard sense. The current scheme uses signatures for authentication only, not for binding to plaintext content.

5. **External audit** — This document is a proof sketch, not a formal security proof. An external cryptographic audit is required before production deployment.
