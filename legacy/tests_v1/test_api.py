"""
API integration tests — FastAPI endpoints via TestClient.
All responses validated for schema, values, and edge cases.
"""
import pytest
from phantom.core.primes.biography import PrimeBiography
from phantom.core.primes.miller_rabin import is_miller_rabin_prime


# ── Health ───────────────────────────────────────────────────────────────────

def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    d = r.json()
    assert d["status"] == "ok"
    assert "engine" in d


# ── Generate — schema ────────────────────────────────────────────────────────

def test_generate_returns_real_prime(client):
    r = client.post("/api/generate", json={"bit_length": 64, "safe": False})
    assert r.status_code == 200
    d = r.json()
    p = int(d["prime_hex"], 16)
    assert is_miller_rabin_prime(p), f"Returned non-prime: {p}"


def test_generate_biography_fields_present(client):
    r = client.post("/api/generate", json={"bit_length": 64, "safe": False})
    assert r.status_code == 200
    bio = r.json()["biography"]
    for field in [
        "candidates_rejected", "entropy_source", "entropy_nist_score",
        "hamming_weight", "is_safe_prime", "miller_rabin_witnesses",
        "lucas_passed", "aks_passed", "fermat_passed",
        "generation_time_ms", "commitment", "commitment_valid",
    ]:
        assert field in bio, f"Missing biography field: {field}"


def test_generate_response_top_level_fields(client):
    r = client.post("/api/generate", json={"bit_length": 64, "safe": False})
    assert r.status_code == 200
    d = r.json()
    assert "prime_hex" in d
    assert "prime_decimal" in d
    assert "bit_length" in d
    assert "biography" in d
    assert "biography_verified" in d


def test_generate_commitment_verifiable(client):
    r = client.post("/api/generate", json={"bit_length": 64, "safe": False})
    assert r.status_code == 200
    d = r.json()
    bio_d = d["biography"]
    commitment_bytes = bytes.fromhex(bio_d["commitment"])
    assert len(commitment_bytes) == 32
    assert d["biography"]["commitment_valid"] is True


def test_generate_entropy_source_locked(client):
    r = client.post("/api/generate", json={"bit_length": 64, "safe": False})
    assert r.status_code == 200
    assert r.json()["biography"]["entropy_source"] == "os.urandom"


def test_generate_nist_score_real(client):
    r = client.post("/api/generate", json={"bit_length": 128, "safe": False})
    assert r.status_code == 200
    score = r.json()["biography"]["entropy_nist_score"]
    assert 0.0 <= score <= 1.0


def test_generate_biography_verified_true(client):
    r = client.post("/api/generate", json={"bit_length": 64, "safe": False})
    assert r.status_code == 200
    assert r.json()["biography_verified"] is True


# ── Generate — safe prime ─────────────────────────────────────────────────────

def test_generate_safe_prime_flag(client):
    r = client.post("/api/generate", json={"bit_length": 64, "safe": True})
    assert r.status_code == 200
    assert r.json()["biography"]["is_safe_prime"] is True


# ── Generate — uniqueness ─────────────────────────────────────────────────────

def test_generate_no_duplicate_primes(client):
    primes = set()
    for _ in range(10):
        r = client.post("/api/generate", json={"bit_length": 64, "safe": False})
        assert r.status_code == 200
        primes.add(r.json()["prime_hex"])
    assert len(primes) == 10, f"Duplicate primes returned — only {len(primes)} unique"


# ── Generate — validation ────────────────────────────────────────────────────

@pytest.mark.parametrize("bits", [0, 63, 4096, -1])
def test_invalid_bit_length_rejected(client, bits):
    r = client.post("/api/generate", json={"bit_length": bits, "safe": False})
    assert r.status_code == 422, f"Expected 422 for bit_length={bits}, got {r.status_code}"


# ── Analytics — record and retrieve ──────────────────────────────────────────

def test_analytics_record_and_retrieve(client):
    payload = {
        "bit_length": 64,
        "safe": False,
        "candidates_rejected": 3,
        "generation_time_ms": 42.0,
        "nist_score": 0.91,
        "hamming_weight": 30,
        "hamming_ratio": 0.469,
        "lucas_passed": True,
        "aks_passed": True,
        "fermat_passed": True,
        "commitment_hex": "a" * 64,
    }
    r = client.post("/api/analytics/record", json=payload)
    assert r.status_code == 201, f"Expected 201, got {r.status_code}: {r.text}"
    sid = r.json()["id"]
    assert isinstance(sid, int) and sid > 0

    sessions = client.get("/api/analytics/sessions").json()
    ids = [s["id"] for s in sessions]
    assert sid in ids


def test_analytics_sessions_returns_list(client):
    r = client.get("/api/analytics/sessions")
    assert r.status_code == 200
    assert isinstance(r.json(), list)


# ── Analytics — entropy test ─────────────────────────────────────────────────

def test_entropy_test_scores_valid_range(client):
    r = client.get("/api/analytics/entropy/test")
    assert r.status_code == 200
    d = r.json()
    for key in ["frequency", "block_frequency", "runs", "maurer", "score"]:
        assert key in d, f"Missing key: {key}"
        assert 0.0 <= d[key] <= 1.0, f"{key} = {d[key]} out of [0,1]"


def test_entropy_test_osurandom_passes(client):
    r = client.get("/api/analytics/entropy/test")
    assert r.status_code == 200
    d = r.json()
    assert d["passes"] is True
    assert d["score"] >= 0.70


# ── Analytics — benchmark ────────────────────────────────────────────────────

def test_benchmark_all_sizes(client):
    r = client.get("/api/analytics/benchmark")
    assert r.status_code == 200
    results = r.json()
    assert len(results) == 4
    sizes = [res["size_bytes"] for res in results]
    assert sizes == sorted(sizes), "Benchmark sizes not in ascending order"
    for res in results:
        assert res["encrypt_ms"] >= 0
        assert res["decrypt_ms"] >= 0


def test_benchmark_fields_present(client):
    r = client.get("/api/analytics/benchmark")
    assert r.status_code == 200
    for res in r.json():
        for field in ["size_bytes", "size_label", "encrypt_ms", "decrypt_ms"]:
            assert field in res, f"Missing benchmark field: {field}"
