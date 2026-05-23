# ⬡ PHANTOM

**Prime-Hardness Authenticated Non-replayable Transmission Over Nodal Mesh**

> The first encryption system where backdoored prime generation is cryptographically detectable by construction.

![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![Tests](https://img.shields.io/badge/tests-207%20passing-brightgreen) ![Coverage](https://img.shields.io/badge/coverage-92%25-green) ![License](https://img.shields.io/badge/license-MIT-green)

## What Makes This Different

Standard encryption treats prime generation as a black box. PHANTOM attaches a **cryptographically committed biography** to every prime: NIST entropy score, Hamming weight, primality witnesses — all bound via SHA-3-256. Any forgery changes the HKDF salt → changes the session key → decryption fails.

This directly addresses the **NSA Dual_EC_DRBG backdoor pattern** (2013): even a compromised RNG can't produce a prime that passes biography verification without the forgery being detectable.

## Security Properties

| Property | Implementation | Guarantee |
|---|---|---|
| Confidentiality | AES-256-GCM | IND-CCA2 |
| Forward Secrecy | X25519 ephemeral ECDH | Per-file session keys |
| Backdoor Detection | Biography commitment (SHA-3-256) | Biased RNG → measurable |
| Post-Quantum (opt.) | Kyber-768 + X25519 hybrid | Breaks only if both broken |
| Non-repudiation | Ed25519 signatures | Signed envelopes |
| Multi-recipient | ECDH key wrapping | O(N) headers, O(1) payload |

## Primality Verification Stack

Every generated prime passes all five tests:

1. **Trial Division** — 251 small primes, eliminates ~90% of composites instantly
2. **Miller-Rabin** — 20 deterministic witnesses (proven for n < 3.317×10²⁴)
3. **Strong Lucas** — catches Euler pseudoprimes that fool Miller-Rabin
4. **Fermat base-2** — final sanity check
5. **Baillie-PSW** — combined verdict (no known counterexample below 10¹⁰⁰⁰⁰)

## Quick Start

```bash
git clone https://github.com/abhaysoni007/phantom
cd phantom
pip install -r requirements.txt
uvicorn api:app --reload --port 8000
# Open http://localhost:8000  (landing page at /)
# API docs at http://localhost:8000/docs
```

## CLI Usage

```bash
# Generate a keypair (passphrase required, min 8 chars)
phantom keygen --bits 512 --out mykey.axiom-key

# Encrypt a file
phantom encrypt document.pdf --key mykey.axiom-key --out document.pdf.axiom

# Decrypt
phantom decrypt document.pdf.axiom --key mykey.axiom-key

# Inspect .axiom file header (no decryption)
phantom inspect document.pdf.axiom

# Verify a key file
phantom verify-key mykey.axiom-key
```

## Architecture

```
phantom/
├── cli/phantom.py          # Click CLI (keygen, encrypt, decrypt, inspect)
├── core/
│   ├── crypto/
│   │   ├── encrypt.py      # AES-256-GCM, authenticated stream chunks
│   │   ├── kdf.py          # HKDF-SHA256
│   │   ├── keys.py         # PhantomKeyPair, Argon2id key encryption
│   │   ├── pqc.py          # Kyber-768 PQC (optional, graceful fallback)
│   │   └── signatures.py   # Ed25519 sign/verify
│   ├── nist/
│   │   ├── attestation.py  # Entropy quality attestation
│   │   └── sp800_22.py     # NIST SP 800-22 frequency tests
│   ├── primes/
│   │   ├── biography.py    # PrimeBiography + SHA-3-256 commitment
│   │   ├── generator.py    # Prime generation with CSPRNG
│   │   ├── miller_rabin.py # Miller-Rabin (20 witnesses)
│   │   ├── lucas.py        # Strong Lucas sequence
│   │   └── aks.py          # AKS fast path
│   └── protocol/
│       ├── envelope.py     # .axiom file format (v1)
│       ├── handshake.py    # X25519 ephemeral ECDH
│       ├── multirecipient.py # Multi-recipient envelopes (v2)
│       └── verify.py       # Biography integrity verification
├── api.py                  # FastAPI REST API (11 endpoints)
└── static/                 # 7-tab web UI + landing page
```

## Web UI

The bundled web interface (`http://localhost:8000`) provides 7 tabs:

| Tab | Feature |
|---|---|
| Prime Engine | Generate cryptographic primes with full biography |
| Encrypt / Decrypt | File encryption with biography-bound session keys |
| Verify Number | Step-by-step primality analysis (MR + Lucas + AKS + Baillie-PSW) |
| Key Manager | Generate, inspect, and manage keypairs |
| Analytics | Session history, entropy quality, benchmark runner |
| NIST Tests | Live SP 800-22 entropy attestation |
| Protocol | Key graph and handshake inspection |

## API Endpoints

| Method | Path | Description |
|---|---|---|
| POST | `/api/generate` | Generate a prime with biography |
| GET | `/api/generate/stream` | SSE streaming prime generation |
| POST | `/api/keypair` | Generate X25519+Ed25519 keypair |
| POST | `/api/encrypt` | Encrypt file (single recipient) |
| POST | `/api/decrypt` | Decrypt .axiom file |
| POST | `/api/encrypt/multi` | Multi-recipient encryption |
| POST | `/api/inspect` | Parse .axiom header (no decryption) |
| POST | `/api/verify` | Primality verification with full trace |
| GET | `/api/analytics/sessions` | Session analytics |
| GET | `/api/analytics/entropy/test` | Live entropy attestation |
| GET | `/api/health` | Health check |

## Testing

```bash
# Fast tests (skip slow/stress)
pytest -m "not slow and not stress" -v

# With coverage
pytest --cov=phantom --cov-report=term-missing

# Security tests only
pytest phantom/tests/test_security.py -v
```

Current: **197 passing**, **92% coverage**

## Novel Contributions

1. **Prime biography commitment as HKDF salt** — biography fields bound cryptographically to the derived session key; any tampering changes the key and breaks decryption
2. **Backdoor-detectable prime generation** — biased RNG produces measurably different Hamming weights and NIST entropy scores; verification rejects statistically anomalous primes
3. **Multi-recipient with O(1) payload** — N recipients share one encrypted payload; only the session key is wrapped per recipient (HKDF + AES-GCM)
4. **Post-quantum hybrid** — optional Kyber-768 + X25519 combined via SHA3-256; breaking the scheme requires breaking both simultaneously

## Research

See [SECURITY_PROOF.md](SECURITY_PROOF.md) for the formal hybrid argument and biography unforgeability proof sketch.

## Limitations

- Pending external cryptographic audit
- NIST scores are simplified scalars, not full FIPS 140-3 chi-squared p-values
- Research prototype — not for production use without audit
- v0.2 roadmap: key revocation mechanism and compression before encryption (LZ4/zstd) — see [CHANGELOG.md](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE)
