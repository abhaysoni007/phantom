# Contributing to PHANTOM

## Development Setup

```bash
git clone https://github.com/abhaysoni007/phantom
cd phantom
pip install -e ".[dev]"
```

## Running Tests

```bash
# Fast tests (recommended during development)
pytest -m "not slow and not stress" -v

# Full suite
pytest --cov=phantom --cov-report=term-missing

# Security tests only
pytest phantom/tests/test_security.py -v
```

## Code Style

Lint with Ruff:
```bash
pip install ruff
ruff check phantom/ --ignore E501
```

## Pull Request Guidelines

1. All fast tests must pass: `pytest -m "not slow and not stress"`
2. Coverage must not drop below 90%
3. Security-sensitive changes require a test in `test_security.py`
4. Cryptographic changes require a comment citing the relevant standard (RFC, NIST SP, etc.)
5. Keep commits focused — one logical change per commit

## Security Issues

Report security vulnerabilities privately via GitHub Security Advisories, not as public issues.

## Architecture Notes

- `phantom/core/crypto/` — symmetric and asymmetric primitives
- `phantom/core/primes/` — prime generation and verification
- `phantom/core/protocol/` — file format and key exchange
- `api.py` — FastAPI endpoints (no business logic — delegates to core)
- `static/` — standalone HTML/CSS/JS web UI (no build step)
