from phantom.core.primes.biography import PrimeBiography, generate_prime_with_biography

def _make_bio(**kw):
    defaults = dict(
        candidates_rejected=5, entropy_source="os.urandom", entropy_nist_score=0.91,
        hamming_weight=256, is_safe_prime=True,
        miller_rabin_witnesses=[2,3,5,7,11], lucas_passed=True,
        aks_passed=True, fermat_passed=True, generation_time_ms=100.0, commitment=b""
    )
    defaults.update(kw)
    return PrimeBiography(**defaults)

def test_commitment_deterministic():
    bio = _make_bio()
    assert bio.compute_commitment() == bio.compute_commitment()
    assert len(bio.compute_commitment()) == 32

def test_commitment_changes_on_tamper():
    bio = _make_bio()
    c1 = bio.compute_commitment()
    bio.candidates_rejected = 999
    assert c1 != bio.compute_commitment()

def test_serialize_roundtrip():
    bio = _make_bio()
    bio.commitment = bio.compute_commitment()
    bio2 = PrimeBiography.deserialize(bio.serialize())
    assert bio2.commitment == bio.commitment
    assert bio2.entropy_nist_score == bio.entropy_nist_score

def test_verify_commitment_pass():
    bio = _make_bio()
    bio.commitment = bio.compute_commitment()
    assert bio.verify_commitment()

def test_verify_commitment_fail_tamper():
    bio = _make_bio()
    bio.commitment = bio.compute_commitment()
    bio.candidates_rejected = 999
    assert not bio.verify_commitment()

def test_generate_with_biography_128():
    prime, bio = generate_prime_with_biography(128, safe=False)
    assert prime.bit_length() == 128
    assert bio.entropy_source == "os.urandom"
    assert bio.verify_commitment()
    assert bio.lucas_passed

def test_generate_safe_with_biography_128():
    prime, bio = generate_prime_with_biography(128, safe=True)
    assert prime.bit_length() == 128
    assert bio.is_safe_prime
    assert bio.verify_commitment()
