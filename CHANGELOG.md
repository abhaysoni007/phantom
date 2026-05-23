# Changelog

All notable changes to PHANTOM are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] — 2026-05-23

### Added

- Prime biography commitment: SHA-3-256 over canonical biography fields bound as HKDF salt
- AES-256-GCM file encryption with X25519 ephemeral ECDH and Ed25519 signatures
- Stream chunk authentication: chunk index + total count encoded in AAD — detects reordering, truncation, and duplication
- Passphrase enforcement: keypair serialization requires passphrase ≥ 8 characters; plaintext key storage removed
- Multi-recipient envelopes: O(N) HKDF-wrapped key headers, O(1) payload, Ed25519 signature over full header set
- Post-quantum layer: Kyber-768 (CRYSTALS-Kyber) module with graceful fallback when liboqs absent
- Baillie-PSW primality stack: trial division → Miller-Rabin (20 witnesses, deterministic for n < 3.317×10²⁴) → Strong Lucas → Fermat → Baillie-PSW
- NIST SP 800-22 entropy attestation embedded in file format
- FastAPI REST API with 11 endpoints including SSE streaming prime generation
- 7-tab web UI: Prime Engine, Encrypt/Decrypt, Verify Number, Key Manager, Analytics, NIST Tests, Protocol
- CLI: keygen, encrypt, decrypt, inspect, verify-key
- 197 tests, 92% coverage
- GitHub Actions: test matrix (Python 3.11 + 3.12), security tests, lint, benchmark workflow

### Security

- Addresses NSA Dual_EC_DRBG backdoor pattern: biased RNG produces measurably anomalous Hamming weights and NIST scores, triggering biography rejection
- Ed25519 signature verification added to multi-recipient decrypt (prevents header substitution)
- HKDF-SHA256 used for session key derivation (replaces raw SHA-256)

## [Unreleased] — Roadmap for v0.2.0

- [ ] Wire Kyber-768 into envelope format (flags bit 0)
- Key revocation mechanism
- Compression before encryption (LZ4/zstd)
- Full AKS primality for large n
- External cryptographic audit
