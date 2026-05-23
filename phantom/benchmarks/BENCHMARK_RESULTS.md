# PHANTOM Benchmark Results

**Date:** 2026-05-23
**Platform:** Windows-11-10.0.26200-SP0
**Python:** 3.14.0

## Encryption Throughput (AES-256-GCM)

| Size | Encrypt (ms) | Decrypt (ms) | Throughput (MB/s) |
|------|-------------|-------------|-----------------|
| 1KB | 0.0 | 0.0 | 261.1 |
| 10KB | 0.01 | 0.0 | 1870.8 |
| 100KB | 0.02 | 0.02 | 4305.8 |
| 1MB | 0.44 | 0.44 | 2283.1 |
| 10MB | 4.92 | 4.69 | 2034.1 |

## Prime Generation (safe=False, 5 runs each)

| Bits | Mean (ms) | Min (ms) | Max (ms) |
|------|-----------|---------|---------|
| 64 | 2.73 | 2.05 | 3.16 |
| 128 | 4.08 | 2.78 | 5.58 |
| 256 | 14.46 | 6.48 | 23.83 |
| 512 | 28.7 | 20.83 | 38.6 |
