# PHANTOM Benchmark Results

**Date:** 2026-05-23
**Platform:** Windows-11-10.0.26200-SP0
**Python:** 3.14.0

## Encryption Throughput (AES-256-GCM)

| Size | Encrypt (ms) | Decrypt (ms) | Throughput (MB/s) |
|------|-------------|-------------|-----------------|
| 1KB | 0.0 | 0.0 | 297.7 |
| 10KB | 0.0 | 0.0 | 2113.8 |
| 100KB | 0.03 | 0.02 | 3900.0 |
| 1MB | 0.48 | 0.49 | 2097.1 |
| 10MB | 4.55 | 4.79 | 2196.8 |

## Prime Generation (safe=False, 5 runs each)

| Bits | Mean (ms) | Min (ms) | Max (ms) |
|------|-----------|---------|---------|
| 64 | 3.07 | 2.56 | 3.44 |
| 128 | 4.24 | 3.26 | 4.64 |
| 256 | 17.18 | 7.23 | 50.61 |
| 512 | 38.74 | 20.56 | 87.03 |
