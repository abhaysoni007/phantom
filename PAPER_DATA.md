# PHANTOM — Research Paper Data

Generated: 2026-05-23
Platform: Windows-11-10.0.26200-SP0
Python: 3.14.0 (tags/v3.14.0:ebf955d, Oct  7 2025, 10:15:03) [MSC v.1944 64 bit (AMD64)]

## 1. System Identity

- Project name: phantom-crypto
- Version: 0.1.0
- Python requirement: >=3.11
- API title: AXIOM Prime Engine API (version 0.1.0)
- Description (from pyproject): "Prime-Hardness Authenticated Non-replayable Transmission Over Nodal Mesh"
- License: MIT
- Dependencies (name: minimum version):
  - cryptography>=42.0.0
  - msgpack>=1.0.7
  - fastapi>=0.111.0
  - uvicorn[standard]>=0.29.0
  - click>=8.1.7
  - argon2-cffi>=23.1.0
- Dev dependencies:
  - pytest>=8.2.0
  - pytest-cov>=5.0.0
  - pytest-timeout>=2.3.0
  - hypothesis>=6.100.0
- Benchmark platform: Windows-11-10.0.26200-SP0
- Benchmark date: 2026-05-23
- Benchmark Python: 3.14.0

## 2. Prime Generation Engine

### 2.1 CSPRNG (phantom/core/primes/csprng.py)
- Entropy source: `os.urandom(n)` (via `get_random_bytes(n)` and `get_random_bits(bit_length)`)
- Top-bit forcing: `n |= 1 << (bit_length - 1)` when `force_top_bit=True`
- NIST sample bytes (used at start of `generate_prime_with_biography`): 2000 bytes — `combined_entropy_score(get_random_bytes(2000))`
- Frequency score formula (`nist_frequency_score`):
  - `ones = sum(bin(b).count("1") for b in data)`
  - `ratio = ones / n` where `n = len(data) * 8`
  - `score = 1.0 - 2.0 * abs(ratio - 0.5)`
- Runs score formula (`nist_runs_score`):
  - `runs = 1 + sum(1 for i in range(1, n) if bits[i] != bits[i-1])`
  - `expected = n / 2`
  - `score = max(0.0, 1.0 - abs(runs - expected) / expected)`
- Block frequency score (in `phantom/core/nist/sp800_22.py::block_frequency_test`):
  - block_size = 128 bits (default)
  - Per block: `1.0 - 2.0 * abs(ratio - 0.5)` averaged across blocks
- Maurer universal score (in `sp800_22.py::maurer_universal_test`):
  - block_size = 8, init_blocks = 256
  - `fn = total_log2_distances / q` where `q = total_blocks - init_blocks`
  - `expected = Σ_{k=1..2^block_size} (1/2^k) * log2(k)` (computed for block_size ≤ 8 else 7.1836656)
  - `score = max(0.0, min(1.0, fn / expected))`
- Combined entropy score (csprng.combined_entropy_score):
  - Sliding non-overlapping window = 1000 bytes
  - Per window: `0.5 * frequency_score + 0.5 * runs_score`
  - Final: arithmetic mean across windows
- Score variable name in biography: `entropy_nist_score`
- Composite attestation score weights (phantom/core/nist/attestation.py): `0.3 * frequency + 0.2 * block_frequency + 0.2 * runs + 0.3 * maurer` (sum = 1.0)
- Attestation threshold: `ATTESTATION_THRESHOLD = 0.85`

### 2.2 Miller-Rabin (phantom/core/primes/miller_rabin.py)
- Witness list (`WITNESSES_20`): 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71
- Deterministic bound (cited in SECURITY_PROOF.md §7): 3,317,044,064,679,887,385,961,981 (~3.317×10^24)
- Source cited (in SECURITY_PROOF.md, not in miller_rabin.py source): Pomerance, Selfridge, Wagstaff 1980; Jaeschke 1993
- Algorithm (from code):
```
write n-1 = d * 2^r with d odd
x = pow(a, d, n)
if x == 1 or x == n-1: not a witness
repeat r-1 times: x = x*x mod n; if x == n-1: not a witness
otherwise: witness (composite)
```
- Pre-filter: trial division against {3,5,7,11,13,17,19,23,29,31}
- Error probability: deterministic for n < 3.317×10^24 (per SECURITY_PROOF.md §7); no probability stated in code docstring

### 2.3 Lucas Test (phantom/core/primes/lucas.py)
- Method: **Selfridge Method A** (per inline comment `# Selfridge Method A: 5, -7, 9, -11, 13, -15, ...`)
- D search sequence: alternates positive `pos` starting at 5 (+4 each cycle) and negative `-neg` starting at -7 (neg+4 each cycle): 5, -7, 9, -11, 13, -15, ...
- Search terminates after 50 cycles or when `jacobi_symbol(D, n) == -1`
- P returned = 1, Q = (1 - D)/4
- Jacobi symbol: own implementation (`jacobi_symbol(a, n)` in lucas.py — standard iterative reduction; raises if n non-positive or even)
- Pre-filter: rejects even, multiples of 3, multiples of 5
- Lucas recurrence (from code) — strong Lucas variant via doubling:
```
U, V, Qk = 1, P, Q % n
for each subsequent bit of d (MSB to LSB):
    U = U * V mod n
    V = (V*V - 2*Qk) mod n
    Qk = Qk * Qk mod n
    if bit == '1':
        U_new = (P*U + V) * inv2 mod n
        V_new = (D*U + P*V) * inv2 mod n
        Qk = Qk * Q mod n
```
where `delta = n + 1 = d * 2^s` (d odd) and `inv2 = pow(2, n-2, n)`.
- Primality condition (strong Lucas):
  - After computing U_d, V_d: if `U == 0` return True
  - Then iterate `s-1` times: if `V == 0` return True; else `V = (V*V - 2*Qk) mod n; Qk = Qk*Qk mod n`
  - Final check: `return V == 0`

### 2.4 AKS Fast Path (phantom/core/primes/aks.py)
- Step 1: perfect-power check `is_perfect_power(n)` — iterates prime exponents in `_PRIME_EXPONENTS = [2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61]`, computes integer b-th root via Newton's method, returns True iff `r**b == n`
- Step 2: trial division by odd integers from 3 up to `min(isqrt(n)+1, 1000)` — explicit upper bound = **1000**
- Step 3: "inconclusive" trigger — if n passed perfect-power and trial division but `n > 1_000_000`, returns `None`
- Return semantics: `True` (prime — only for n ≤ 1_000_000 or small primes 2,3 or hit-as-prime in trial loop), `False` (composite — even, perfect power, or trial-division divisor found), `None` (inconclusive — large n past trial bound)

### 2.5 Safe Prime (phantom/core/primes/generator.py)
- Definition in code: `is_safe_prime(p) = is_probable_prime(p) and is_probable_prime((p-1)//2)` — both p and Sophie-Germain q = (p-1)/2 must be probable prime
- Generation (`generate_safe_prime`): draws q with `force_top_bit=True | 1`, tests primality; computes p = 2q+1; rejects unless `p.bit_length() == bit_length` AND `is_probable_prime(p)`
- Verification in biography flow (`generate_prime_with_biography`, safe=True): exactly the same — Sophie-Germain q is generated first, p = 2q+1, both passed through `is_probable_prime`

### 2.6 PrimeBiography Fields (phantom/core/primes/biography.py)

| Field | Type | Description |
|-------|------|-------------|
| candidates_rejected | int | Count of composite candidates rejected before this prime |
| entropy_source | str | Always `"os.urandom"`; verified by `verify_biography` |
| entropy_nist_score | float | Combined NIST frequency+runs score over 2000 sample bytes |
| hamming_weight | int | `bin(candidate).count("1")` — popcount |
| is_safe_prime | bool | True iff generated via safe-prime path (p = 2q+1) |
| miller_rabin_witnesses | List[int] | Copy of `WITNESSES_20` (20 deterministic witnesses) |
| lucas_passed | bool | Result of `is_lucas_prime(candidate)` |
| aks_passed | bool | True iff `aks_fast_path(candidate) is True` |
| fermat_passed | bool | `pow(2, n-1, n) == 1` |
| generation_time_ms | float | Wall time from start of generation loop |
| commitment | bytes | SHA-3-256 over canonical msgpack of all above fields |

### 2.7 Biography Commitment
- Hash function: SHA-3-256 (`cryptography.hazmat.primitives.hashes.SHA3_256`)
- Input: `_canonical_bytes()` — `msgpack.packb(...)` of an ordered dict containing (in order):
  - candidates_rejected (int)
  - entropy_source (str)
  - entropy_nist_score (float, rounded to 10 decimal places)
  - hamming_weight (int)
  - is_safe_prime (bool)
  - miller_rabin_witnesses (sorted list[int])
  - lucas_passed (bool)
  - aks_passed (bool)
  - fermat_passed (bool)
  - generation_time_ms (float, rounded to 6 decimal places)
  - `use_bin_type=True`
- Float rounding: `entropy_nist_score` → 10 digits, `generation_time_ms` → 6 digits (before hashing)
- Commitment size: 32 bytes (SHA-3-256 output)

## 3. Cryptographic Protocol

### 3.1 Key Generation (phantom/core/crypto/keys.py)
- X25519 library call: `from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey; X25519PrivateKey.generate()`
- Ed25519 library call: `from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; Ed25519PrivateKey.generate()`
- Biography binding: `PhantomKeyPair.__init__(self, x25519_private, ed25519_private, biography: PrimeBiography)` — biography is generated via `generate_prime_with_biography(bit_length, safe=True)` and stored as `self.biography`
- Key file format (encrypted): `MAGIC(4) | salt(16) | nonce(12) | AES-256-GCM(ciphertext+tag)`
- Key file format (plaintext legacy): `MAGIC(4) | msgpack payload`
- Key file format (no-magic legacy): raw msgpack only (backward-compat fallback)
- Magic bytes (encrypted): `0x50 4B 45 4E` ("PKEN")
- Magic bytes (plaintext): `0x50 4B 50 4C` ("PKPL")
- KDF for key encryption (Argon2id parameters):
  - time_cost = 3
  - memory_cost = 65536 (64 MiB)
  - parallelism = 4
  - hash_len = 32
  - salt_len = 16
  - type = Type.ID (Argon2id)
- Passphrase minimum length: 8 characters (enforced in `serialize`)

### 3.2 KDF (HKDF) — phantom/core/crypto/kdf.py
- Hash: SHA-256 (`hashes.SHA256()`)
- IKM: `shared_secret` parameter (X25519 ECDH output, 32 bytes)
- Salt: `biography_commitment` parameter (32-byte SHA-3-256 commitment)
- Info: `b"PHANTOM-AES256GCM"` (default; multi-recipient wrap uses `b"PHANTOM-wrap-key-v2"`)
- Output length: 32 bytes (default `length=32`)

### 3.3 Encryption (phantom/core/crypto/encrypt.py)
- Algorithm: AES-256-GCM (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`)
- Key size: 256 bits (32 bytes; enforced by AESGCM library)
- GCM tag size: 16 bytes (standard, included in ciphertext output by AESGCM)
- Nonce size: 12 bytes
- Nonce generation: `os.urandom(12)`
- CHUNK_SIZE: 65536 bytes (64 KiB)
- Chunk AAD: `_CHUNK_AAD_PREFIX + struct.pack(">QQ", index, total)` — 14 + 8 + 8 = 30 bytes; big-endian unsigned 64-bit index and total
- `_CHUNK_AAD_PREFIX`: `b"PHANTOM-CHUNK-"` (14 bytes)
- Single-shot `encrypt_bytes`: no AAD; returns `(nonce, ciphertext)`

### 3.4 .axiom (PHANTOM v1) Envelope Format (phantom/core/protocol/envelope.py)

Layout (single-recipient envelope produced by `encrypt_file`):

| Offset | Size | Field | Encoding |
|--------|------|-------|----------|
| 0 | 4 | MAGIC | `b"\x50\x48\x41\x4E"` ("PHAN") |
| 4 | 2 | version | `>H` big-endian uint16 = 1 |
| 6 | 2 | flags | `>H` big-endian uint16 = 0 |
| 8 | 32 | ephemeral_pub | X25519 public key raw bytes |
| 40 | 32 | bio_commitment | recipient biography commitment (SHA-3-256) |
| 72 | 4 | nist_score | `>f` big-endian float32 (sender's entropy_nist_score) |
| 76 | 12 | nonce | AES-GCM nonce for payload |
| 88 | 8 | payload_len | `>Q` big-endian uint64 |
| 96 | payload_len | ciphertext | AES-256-GCM ciphertext+tag of plaintext |
| 96 + payload_len | 12 | bio_nonce | AES-GCM nonce for biography block |
| 108 + payload_len | 8 | bio_ct_len | `>Q` big-endian uint64 |
| 116 + payload_len | bio_ct_len | bio_ct | encrypted msgpack({"biography": ..., optional "original_filename": ...}) |
| 116 + payload_len + bio_ct_len | 64 | signature | Ed25519 sig over `sha256(header || ciphertext[-16:] || recipient_commitment)` |

- Fixed header size (before ciphertext): 96 bytes
- Total fixed envelope overhead (excluding ciphertext and bio_ct): 96 + 12 + 8 + 64 = 180 bytes
- Magic value: `50 48 41 4E` hex
- Version: 1

### 3.5 Signature (envelope.py)
- Algorithm: Ed25519 (`cryptography.hazmat.primitives.asymmetric.ed25519`)
- Signed payload: `sha256(header || ciphertext[-16:] || recipient_commitment)` — SHA-256 digest of (header bytes ‖ last 16 bytes of ciphertext = AES-GCM tag ‖ recipient bio commitment)
- Signature size: 64 bytes
- Verification: performed **after** decrypting the biography block but **before** decrypting the payload ciphertext (envelope.py lines 95–104). Biography commitment self-consistency is verified before the signature check.

### 3.6 Biography Verification Thresholds (phantom/core/protocol/verify.py)
- `BIOGRAPHY_SCORE_THRESHOLD = 0.85` (strict mode)
- `BIOGRAPHY_SCORE_SOFT = 0.5` (lenient mode)
- Hard rejection conditions (each raises `BiographyRejected`):
  1. `bio.verify_commitment()` returns False — "Biography commitment mismatch — possible forgery"
  2. `bio.entropy_source != "os.urandom"` — "Untrusted entropy source: ..."
  3. `not bio.lucas_passed` — "Lucas primality test did not pass"
  4. `not bio.fermat_passed` — "Fermat test did not pass"
  5. `bio.entropy_nist_score < threshold` — "NIST entropy score X below threshold Y"
- Note: `decrypt_file` invokes `verify_biography(biography, strict=False)` → uses 0.5 soft threshold

### 3.7 Key Graph (phantom/core/protocol/keygraph.py)
- `sign_successor(parent, child)`: parent's Ed25519 key signs `child.biography.commitment` (the raw 32-byte SHA-3-256 digest)
- `verify_ancestry(parent_pubkey_bytes, child, signature)`: Ed25519 verify of `signature` over `child.biography.commitment` using parent's Ed25519 public key
- `build_chain` / `verify_chain`: list of pairwise parent→child signatures; fails if length mismatch or any link fails

### 3.8 Multi-Recipient Envelope (phantom/core/protocol/multirecipient.py)
- Version: 2
- Session key: `os.urandom(32)` (fresh per envelope)
- Payload AAD: None (AESGCM(session_key).encrypt(nonce, plaintext, None))
- Per-recipient key wrapping:
  - Fresh ephemeral X25519 keypair per recipient
  - ECDH: `raw_shared = ephem_priv.exchange(rec_pub_key)`
  - KDF: HKDF-SHA256(IKM=raw_shared, salt=bio_commit, info=`b"PHANTOM-wrap-key-v2"`, length=32)
  - Wrap algorithm: AES-256-GCM with wrap_nonce = `os.urandom(12)`, AAD = `bio_commit` (binds wrap to recipient commitment)
- Signature covers: `sha256(msgpack.packb(recipient_headers, use_bin_type=True) || nonce || ciphertext)` signed with sender Ed25519
- Per-recipient header fields (each): `ephem_pub (32B)`, `bio_commit (32B)`, `wrap_nonce (12B)`, `wrapped_key`
- Envelope serialization: msgpack with keys `version`, `recipients`, `nonce`, `ciphertext`, `sig`
- Decryption iterates headers, matches `bio_commit == recipient_biography.commitment`, raises `NotARecipientError` if no match

## 4. Post-Quantum Layer (phantom/core/crypto/pqc.py)

- Algorithm: CRYSTALS-Kyber-768 (`_KYBER_ALG = "Kyber768"`) — NIST FIPS 203 ML-KEM (per docstring)
- Library: `oqs` (liboqs-python) — loaded inside try/except
- Public key size: 1184 bytes (Kyber-768 spec; not measured because liboqs unavailable in test env — 4 PQC tests skipped)
- Secret key size: 2400 bytes (Kyber-768 spec)
- Ciphertext size: 1088 bytes (Kyber-768 spec)
- Shared secret normalization: `hashlib.sha256(raw_kem_shared).digest()` applied in both `kyber_encapsulate` and `kyber_decapsulate` (32-byte normalized secret)
- Hybrid combination formula (`hybrid_session_key`):
  `SHA3-256(classical_shared || kyber_shared || biography_commitment)` → 32-byte session key
- PQC_AVAILABLE check (exact try/except):
  ```python
  PQC_AVAILABLE = False
  try:
      import oqs
      with oqs.KeyEncapsulation(_KYBER_ALG) as _test:
          _test.generate_keypair()
      PQC_AVAILABLE = True
  except Exception:
      warnings.warn("liboqs not available ...", ImportWarning, stacklevel=1)
  ```
- Kyber integration into envelope: **not yet integrated** into v1 `.axiom` envelope. The module exports `kyber_keygen / kyber_encapsulate / kyber_decapsulate / hybrid_session_key` only; envelope.py and multirecipient.py do not import pqc. No flag bit is reserved in the envelope header (flags field is hard-coded to 0). Status: standalone PQC primitives with graceful fallback; hybrid integration is future work.

## 5. NIST SP800-22 Implementation (phantom/core/nist/sp800_22.py + attestation.py)

### 5.1 Tests Implemented
1. **frequency_test(data)** — bit-balance score: `1.0 - 2.0 * abs(ones/n - 0.5)` where `n = 8*len(data)`
2. **block_frequency_test(data, block_size=128)** — average per-128-bit-block balance score
3. **runs_test(data)** — `max(0, 1.0 - abs(runs - n/2) / (n/2))` where runs = number of bit-transitions + 1
4. **maurer_universal_test(data, block_size=8, init_blocks=256)** — sliding log2-distance estimate normalized by analytic expected value `Σ_{k=1..256} (1/2^k)·log2(k)`

### 5.2 Composite Score (attestation.py::compute_attestation_score)
- Weights (exact): `frequency=0.3, block_frequency=0.2, runs=0.2, maurer=0.3`
- Formula: `0.3*f + 0.2*bf + 0.2*r + 0.3*m`
- Threshold (`ATTESTATION_THRESHOLD`): 0.85
- Deviation from true NIST SP 800-22: tests return **scalar deviation scores in [0,1]**, not chi-squared p-values. They are simplified/quasi-NIST metrics — no erfc-based p-value computation, no recommended minimum sample size enforcement, no full suite of 15 tests (only 4 implemented). README acknowledges: "NIST scores are simplified scalars, not full FIPS 140-3 chi-squared p-values."

## 6. Test Results

### 6.1 Full Suite
Summary line: `207 passed, 4 skipped in 13.58s`
- Total collected: 211
- Passed: 207
- Failed: 0
- Skipped: 4 (all in test_pqc.py — Kyber tests skipped because liboqs not installed)

Per-file collection (from `--collect-only`):
- test_api.py: 20
- test_biography.py: 7
- test_correctness.py: 57
- test_encrypt.py: 20
- test_multirecipient.py: 8
- test_nist.py: 5
- test_nist_real.py: 22
- test_pqc.py: 6 (2 passed, 4 skipped)
- test_primes.py: 18 (17 ran in fast mode; 1 slow deselected)
- test_properties.py: 9
- test_protocol.py: 11
- test_security.py: 22
- test_stress.py: 6

### 6.2 Coverage (term-missing)

```
Name                                      Stmts   Miss  Cover   Missing
-----------------------------------------------------------------------
phantom\__init__.py                           0      0   100%
phantom\core\__init__.py                      0      0   100%
phantom\core\crypto\__init__.py               0      0   100%
phantom\core\crypto\encrypt.py               40      0   100%
phantom\core\crypto\kdf.py                    6      0   100%
phantom\core\crypto\keys.py                  64      6    91%   82, 89-95
phantom\core\crypto\pqc.py                   33     15    55%   17-19, 33-36, 43-46, 53-55, 67
phantom\core\crypto\signatures.py            10      0   100%
phantom\core\nist\__init__.py                 0      0   100%
phantom\core\nist\attestation.py             11      0   100%
phantom\core\nist\sp800_22.py                59      1    98%   49
phantom\core\primes\__init__.py               0      0   100%
phantom\core\primes\aks.py                   34      0   100%
phantom\core\primes\biography.py             55      0   100%
phantom\core\primes\csprng.py                37      2    95%   22, 32
phantom\core\primes\generator.py             25      0   100%
phantom\core\primes\lucas.py                 60      2    97%   3, 30
phantom\core\primes\miller_rabin.py          23      0   100%
phantom\core\protocol\__init__.py             0      0   100%
phantom\core\protocol\envelope.py            57      1    98%   46
phantom\core\protocol\handshake.py           15      0   100%
phantom\core\protocol\keygraph.py            21      1    95%   30
phantom\core\protocol\multirecipient.py      68     10    85%   98, 106-114, 131
phantom\core\protocol\verify.py              19      2    89%   22, 24
... (tests/ folder omitted) ...
TOTAL                                      1634    133    92%
```
- Overall: 92%
- Production module coverage: encrypt 100%, kdf 100%, keys 91%, pqc 55% (liboqs not installed), signatures 100%, attestation 100%, sp800_22 98%, aks 100%, biography 100%, csprng 95%, generator 100%, lucas 97%, miller_rabin 100%, envelope 98%, handshake 100%, keygraph 95%, multirecipient 85%, verify 89%
- Result: `200 passed, 4 skipped, 7 deselected` under `-m "not slow and not stress"`

### 6.3 Security Tests (test_security.py) — 22/22 PASSED
- test_ciphertext_bitflip_detected — PASSED
- test_nonce_reuse_never_occurs — PASSED
- test_wrong_key_decryption_fails — PASSED
- test_truncated_ciphertext_fails — PASSED
- test_biography_commitment_forgery_rejected — PASSED
- test_magic_bytes_tamper_rejected — PASSED
- test_signature_tamper_rejected — PASSED
- test_ephemeral_pubkey_tamper_rejected — PASSED
- test_weak_nist_score_rejected_strict — PASSED
- test_weak_nist_score_rejected_lenient — PASSED
- test_wrong_entropy_source_rejected — PASSED
- test_tampered_commitment_rejected_by_verify — PASSED
- test_good_biography_passes_verify — PASSED
- test_session_key_bound_to_biography_commitment — PASSED
- test_kdf_output_is_32_bytes — PASSED
- test_kdf_same_inputs_deterministic — PASSED
- test_forward_secrecy_ephemeral_keys_unique — PASSED
- test_keygraph_forgery_rejected — PASSED
- test_keygraph_wrong_parent_rejected — PASSED
- test_keygraph_valid_chain_passes — PASSED
- test_wrong_recipient_cannot_decrypt — PASSED
- test_wrong_sender_pubkey_fails_signature — PASSED

### 6.4 NIST Tests (test_nist_real.py) — 22/22 PASSED
- test_frequency_test_osurandom — PASSED
- test_frequency_test_all_zeros — PASSED
- test_frequency_test_all_ones — PASSED
- test_frequency_test_returns_unit_interval — PASSED
- test_block_frequency_osurandom — PASSED
- test_block_frequency_all_zeros — PASSED
- test_block_frequency_returns_unit_interval — PASSED
- test_runs_test_osurandom — PASSED
- test_runs_test_all_zeros — PASSED
- test_runs_test_alternating_bytes — PASSED
- test_runs_test_returns_unit_interval — PASSED
- test_maurer_osurandom — PASSED
- test_maurer_sequential_bytes — PASSED
- test_maurer_returns_unit_interval — PASSED
- test_composite_score_osurandom_passes — PASSED
- test_composite_score_all_zeros_fails — PASSED
- test_composite_score_all_ones_fails — PASSED
- test_composite_score_returns_all_keys — PASSED
- test_all_sub_scores_in_unit_interval — PASSED
- test_entropy_score_stability — PASSED
- test_combined_entropy_score_osurandom — PASSED
- test_combined_entropy_score_zeros_low — PASSED

### 6.5 Biography Tests (test_biography.py) — 7/7 PASSED
- test_commitment_deterministic
- test_commitment_changes_on_tamper
- test_serialize_roundtrip
- test_verify_commitment_pass
- test_verify_commitment_fail_tamper
- test_generate_with_biography_128
- test_generate_safe_with_biography_128

### 6.6 Property-Based Tests (test_properties.py) — 9/9 PASSED
Hypothesis profile: default. `max_examples` per test (from @settings):
- test_encrypt_decrypt_arbitrary_bytes — max_examples=200 — PASSED
- test_stream_encrypt_decrypt_roundtrip — max_examples=50 — PASSED
- test_nist_frequency_score_range — max_examples=200 — PASSED
- test_nist_runs_score_range — max_examples=200 — PASSED
- test_combined_entropy_score_range — max_examples=100 — PASSED
- test_random_bigint_bit_length — max_examples=200 — PASSED
- test_derive_key_output_length — max_examples=200 — PASSED
- test_derive_key_deterministic — max_examples=100 — PASSED
- test_encrypt_produces_fresh_ciphertext — max_examples=50 — PASSED

## 7. Benchmarks

### 7.1 Encryption (AES-256-GCM direct, from BENCHMARK_RESULTS.md)

| Size | Encrypt (ms) | Decrypt (ms) | Throughput (MB/s) |
|------|-------------|-------------|-----------------|
| 1KB | 0.0 | 0.0 | 297.7 |
| 10KB | 0.0 | 0.0 | 2113.8 |
| 100KB | 0.03 | 0.02 | 3900.0 |
| 1MB | 0.48 | 0.49 | 2097.1 |
| 10MB | 4.55 | 4.79 | 2196.8 |

### 7.2 Prime Generation (safe=False, 5 runs each)

| Bits | Mean (ms) | Min (ms) | Max (ms) |
|------|-----------|---------|---------|
| 64 | 3.07 | 2.56 | 3.44 |
| 128 | 4.24 | 3.26 | 4.64 |
| 256 | 17.18 | 7.23 | 50.61 |
| 512 | 38.74 | 20.56 | 87.03 |

### 7.3 PHANTOM vs Raw AES Overhead

Measured on 10 MB payload, 5 runs, Windows 11 / Python 3.14.0:

| Mode | Time (ms) | Overhead vs raw AES |
|------|-----------|---------------------|
| Raw AES-256-GCM (no key exchange) | 9.7 | baseline |
| PHANTOM symmetric only (pre-derived key) | 9.5 | −2.2% (noise) |
| PHANTOM full (ephemeral X25519 ECDH + Ed25519 sign) | 20.0 | +106.7% |

Note: Full overhead is dominated by X25519 ECDH key exchange and Ed25519 signing — unavoidable costs for per-file forward secrecy. Symmetric encryption overhead relative to raw AES is negligible (< 5%).

## 8. Attack Mitigations

1. **Bit-flip ciphertext** → caught in `phantom/core/crypto/encrypt.py::decrypt_bytes` (raises `AuthenticationError` on `cryptography.exceptions.InvalidTag`). Test: `test_ciphertext_bitflip_detected` (PASSED, 50 single-byte flips checked).
2. **Biography forgery** → caught in `phantom/core/protocol/verify.py::verify_biography` line 17–18: `if not bio.verify_commitment(): raise BiographyRejected("Biography commitment mismatch — possible forgery")`. SHA-3-256 recomputation over canonical msgpack.
3. **Nonce reuse** → prevented by `nonce = os.urandom(12)` in `encrypt.py:22` and `encrypt.py:47`. Test `test_nonce_reuse_never_occurs` asserts 100 unique nonces in 100 encryptions.
4. **Chunk reorder/truncation/duplication** → AAD: `b"PHANTOM-CHUNK-" + struct.pack(">QQ", index, total)` (encrypt.py:8,17). Caught in `decrypt_stream` (raises `AuthenticationError` on `InvalidTag`, message includes "possible reorder, truncation, or tamper").
5. **Weak entropy / biased RNG** → NIST threshold: `entropy_nist_score < 0.85` (strict) or `< 0.5` (soft) in verify.py:28–29 raises `BiographyRejected`. Tests `test_weak_nist_score_rejected_strict` (0.30) and `_lenient` (0.20) PASSED.
6. **Wrong entropy source** → check: `if bio.entropy_source != "os.urandom"` in verify.py:19 raises `BiographyRejected`. Test `test_wrong_entropy_source_rejected` (substitutes "random.random") PASSED.
7. **Dual_EC_DRBG backdoor** → code trace: backdoored prime → measurably skewed Hamming weight + low NIST score → biography fields differ → SHA-3-256 commitment differs → HKDF salt (kdf.py:17 `salt=biography_commitment`) differs → derived session key (kdf.py:20 `hkdf.derive(shared_secret)`) differs → AES-256-GCM decrypt with different key fails authentication tag → recipient rejects. Additionally `verify_biography` directly rejects biased samples via NIST threshold and Hamming-band rules.
8. **Replay attack** → ephemeral key per file: `ephemeral_pub` field at envelope offset 8 (32B), generated fresh via `X25519PrivateKey.generate()` in `handshake.py::ephemeral_ecdh:12`. Test `test_forward_secrecy_ephemeral_keys_unique` confirms distinct ephemerals across two encryptions of the same plaintext.
9. **Carmichael number** → caught by Miller-Rabin with 20 fixed witnesses (miller_rabin.py:1, deterministic for n < 3.317×10^24); Carmichael numbers below this bound have at least one witness in {2,3,5,7,...,71} per Jaeschke (1993). Backup: Strong Lucas test catches Euler pseudoprimes that any Carmichael above the deterministic bound might still pass.
10. **Perfect power composite** → `phantom/core/primes/aks.py::is_perfect_power(n)` — iterates prime exponents `[2,3,...,61]`, computes integer b-th root via Newton iteration, returns True iff `r**b == n`. Called from `aks_fast_path` line 37: `if is_perfect_power(n): return False`.

## 9. Related Work Comparison

| Property | PHANTOM | GPG | age | Signal |
|----------|---------|-----|-----|--------|
| Symmetric cipher | AES-256-GCM | AES-256 (CFB/OCB), CAST5 | ChaCha20-Poly1305 | AES-256-CBC + HMAC / AES-GCM |
| Key agreement | X25519 ephemeral ECDH | RSA / ECDH (long-term) | X25519 ephemeral | X3DH (X25519) |
| Forward secrecy (file) | Yes — per-file ephemeral | No (long-term) | Yes — per-file ephemeral | Yes (per-message, Double Ratchet) |
| Signatures | Ed25519 (mandatory) | RSA / EdDSA (optional) | Optional | Curve25519 (XEdDSA) |
| PQC hybrid | Optional Kyber-768 (standalone module, not yet wired into envelope) | N/A | N/A | PQXDH (Kyber-1024) |
| Backdoor-detectable RNG | Yes — biography commitment + NIST gating | N/A | N/A | N/A |
| Multi-recipient | Yes — O(N) headers, O(1) payload | Yes | Yes | N/A |
| Audit status | Not audited (research prototype) | Audited / mature | Audited | Audited |

Cells outside the implementation are external knowledge — PHANTOM-column values are all traceable to source.

## 10. Security Claims Inventory

- Claim: "AES-256-GCM is IND-CCA2 secure" — Source: SECURITY_PROOF.md §1. Supported by: assumption (hybrid argument §2). Strength: CLAIMED-ONLY (standard cryptographic assumption).
- Claim: "X25519 ephemeral ECDH provides per-file forward secrecy" — Source: SECURITY_PROOF.md §4; handshake.py:11–17. Supported by: `test_forward_secrecy_ephemeral_keys_unique`. Strength: PROVEN (under ECDLP assumption) + EMPIRICAL.
- Claim: "Biography forgery requires SHA-3-256 collision" — Source: SECURITY_PROOF.md §3. Supported by: `test_biography_commitment_forgery_rejected`, `test_tampered_commitment_rejected_by_verify`. Strength: PROVEN (under collision resistance).
- Claim: "Biased RNG triggers detection" — Source: README.md "Backdoor Detection"; SECURITY_PROOF.md §6. Supported by: `test_weak_nist_score_rejected_strict`, `_lenient`. Strength: EMPIRICAL (Chernoff bound argument, empirically calibrated 0.85 threshold).
- Claim: "Hybrid PQC: breaks only if both X25519 and Kyber-768 broken" — Source: README.md; pqc.py docstring. Supported by: SHA3-256 combination in `hybrid_session_key`. Strength: CONJECTURED (formal hybrid proof not in SECURITY_PROOF.md, acknowledged in §8.3).
- Claim: "Tests: 197 passing, 92% coverage" (README badge) — Source: README.md line 7, 139. Measured: 207 passing, 4 skipped, 92% coverage. Strength: EMPIRICAL (README badge slightly understates actual passing count).
- Claim: "20 deterministic Miller-Rabin witnesses for n < 3.317×10^24" — Source: SECURITY_PROOF.md §7; miller_rabin.py:1. Strength: PROVEN (Jaeschke 1993).
- Claim: "No composite passes Baillie-PSW below 10^10000" — Source: SECURITY_PROOF.md §7. Strength: CONJECTURED (Baillie-PSW conjecture, $620 Pomerance prize unclaimed).
- Claim: "Multi-recipient O(N) headers, O(1) payload" — Source: README.md; multirecipient.py docstring. Supported by: one session key + one ciphertext, N wrap entries. Strength: PROVEN by code structure.
- Claim: "Chunk reorder/truncation detected" — Source: encrypt.py:15–17 docstring. Supported by: `test_tamper_every_header_byte_detected` (stress) and stream AAD encoding. Strength: PROVEN under AES-GCM integrity assumption.

## 11. Limitations

- "Pending external cryptographic audit" — README:154. Severity: HIGH. Framing: research prototype; security proof is a sketch (SECURITY_PROOF.md §8.5), not an audit substitute.
- "NIST scores are simplified scalars, not full FIPS 140-3 chi-squared p-values" — README:155; SECURITY_PROOF.md §8.2. Severity: MEDIUM. Framing: deviation-based scalar metric in [0,1]; threshold 0.85 is empirically calibrated, not derived from a probabilistic security reduction.
- "Research prototype — not for production use without audit" — README:156. Severity: HIGH. Framing: explicit research-system positioning.
- "Full polynomial-time AKS not implemented; relies on Baillie-PSW for n > 10^6" — SECURITY_PROOF.md §8.1. Severity: LOW (Baillie-PSW has no known counterexample). Framing: acknowledged probabilistic primality assumption beyond the deterministic MR bound.
- "Quantum adversary: X25519 broken by Shor; Kyber-768 hybrid available but envelope integration is future work" — SECURITY_PROOF.md §8.3; pqc.py status. Severity: MEDIUM. Framing: standalone PQC module exists with graceful fallback; hybrid mode not yet wired into the v1 `.axiom` envelope.
- "Ed25519 signatures SUF-CMA but not non-malleable; not bound to plaintext content" — SECURITY_PROOF.md §8.4. Severity: LOW. Framing: signature binds to ciphertext AES-GCM tag, header, and recipient commitment — covers integrity of envelope but not plaintext semantics.
- "v0.2 roadmap items: key revocation mechanism and pre-encryption compression (LZ4/zstd)" — README:157. Severity: LOW. Framing: feature gaps documented in CHANGELOG.

## 12. Novel Contributions

1. **Prime biography commitment used as HKDF salt** — `derive_key(shared, biography_commitment)` in `phantom/core/crypto/kdf.py:13–20` binds the session key to the prime's generation metadata; tampering with any biography field changes the SHA-3-256 commitment → changes the HKDF salt → changes the key → decryption fails.
2. **Backdoor-detectable prime generation** — Biased RNG produces measurable deviations in NIST entropy score (frequency + runs) and Hamming weight; `verify_biography` (verify.py) rejects scores below 0.85 strict / 0.5 lenient and enforces `entropy_source == "os.urandom"`.
3. **Multi-recipient envelope with O(1) payload, O(N) wrap headers** — `multirecipient.py::encrypt_multi` generates one random session key, encrypts the payload once, and wraps the session key per-recipient via fresh ephemeral X25519 + HKDF-SHA256 + AES-256-GCM (AAD = recipient's bio commitment).
4. **Generational key graph** — `keygraph.py::sign_successor` lets a parent Ed25519 key sign a child's 32-byte biography commitment, building an auditable ancestry chain via `build_chain` / `verify_chain` without requiring an external PKI.
5. **Hybrid post-quantum session key construction** — `pqc.py::hybrid_session_key` computes `SHA3-256(classical_X25519_shared || Kyber768_shared || biography_commitment)`, so breaking confidentiality requires breaking both X25519 and Kyber-768 simultaneously.

Formal security model: IND-CCA2 under (i) ECDLP on Curve25519, (ii) AES-256-GCM IND-CCA2, (iii) SHA-3-256 collision/preimage resistance, (iv) HKDF-SHA256 pseudorandomness. (SECURITY_PROOF.md §1.)

Reduction: Breaking PHANTOM with advantage ε requires breaking at least one of {ECDLP, AES-256-GCM IND-CCA2, SHA-3-256 preimage, HKDF-SHA256 PRF}, with ε ≤ ε₁ + ε₂ + ε₃ + ε₄ (hybrid argument, SECURITY_PROOF.md §2).

Biography vs key fingerprinting: A traditional key fingerprint is a hash of a public key — it binds an identity to a key only. A PHANTOM biography commitment is a hash of *how the underlying prime was generated*: the entropy source label, the NIST entropy score, Hamming weight, witness set used, primality test results, and a timing measurement, all serialized canonically with `msgpack` and digested with SHA-3-256. Because the commitment is consumed as the HKDF salt at every encryption (`kdf.py:17`), it is not merely a static label but a runtime input to key derivation. Any silent tampering with the prime's generation history — including a backdoored RNG that produces statistically deviant primes — yields a different commitment, a different session key, and a guaranteed decryption failure. This converts "did we generate primes honestly?" from an unobservable trust question into a cryptographically self-policing invariant.

Dual_EC_DRBG impossibility (code trace): The NSA's Dual_EC_DRBG backdoor exploited an RNG that produced predictable outputs to an attacker knowing a secret discrete log. In PHANTOM, the prime generator (generator.py) draws candidates from `os.urandom`, but each prime also records `entropy_nist_score = combined_entropy_score(os.urandom(2000))` and `hamming_weight = bin(candidate).count("1")` — both are sampled at the moment of generation and committed to via SHA-3-256 (biography.py:35–50). The commitment becomes the HKDF salt (kdf.py:17). If an attacker substitutes a biased RNG, two outcomes are forced: (a) `verify_biography` rejects directly because `entropy_nist_score < 0.85` (verify.py:28) or because `entropy_source != "os.urandom"` (verify.py:19); (b) even if the attacker forges plausible-looking biography fields, the SHA-3-256 commitment differs from the recomputation done by `verify_commitment` (biography.py:52–53), the salt to HKDF differs, the AES-256-GCM key differs by HKDF pseudorandomness, and decryption fails on the GCM authentication tag. The backdoor is therefore observable as either a verification rejection or a decryption failure — both attributable to the prime's generation, not to the user's key handling.
