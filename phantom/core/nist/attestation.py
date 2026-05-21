from phantom.core.nist.sp800_22 import frequency_test, block_frequency_test, runs_test, maurer_universal_test

ATTESTATION_THRESHOLD = 0.85


def compute_attestation_score(data: bytes) -> float:
    """
    Weighted average of 4 NIST tests.
    Returns score in [0,1]. os.urandom should be > 0.85. All-zeros < 0.5.
    """
    f = frequency_test(data)
    bf = block_frequency_test(data)
    r = runs_test(data)
    m = maurer_universal_test(data)
    return 0.3 * f + 0.2 * bf + 0.2 * r + 0.3 * m


def attest_entropy(data: bytes) -> dict:
    score = compute_attestation_score(data)
    return {
        "score": score,
        "passes": score >= ATTESTATION_THRESHOLD,
        "frequency": frequency_test(data),
        "block_frequency": block_frequency_test(data),
        "runs": runs_test(data),
        "maurer": maurer_universal_test(data),
    }
