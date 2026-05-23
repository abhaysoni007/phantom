from phantom.core.primes.biography import PrimeBiography

BIOGRAPHY_SCORE_THRESHOLD = 0.85
BIOGRAPHY_SCORE_SOFT = 0.5


class BiographyRejected(Exception):
    pass


def verify_biography(bio: PrimeBiography, strict: bool = True) -> float:
    """
    Verify biography commitment and compute quality score.
    Raises BiographyRejected if commitment invalid or score below threshold.
    Returns score [0,1].
    """
    if not bio.verify_commitment():
        raise BiographyRejected("Biography commitment mismatch — possible forgery")
    if bio.entropy_source != "os.urandom":
        raise BiographyRejected(f"Untrusted entropy source: {bio.entropy_source}")
    if not bio.lucas_passed:
        raise BiographyRejected("Lucas primality test did not pass")
    if not bio.fermat_passed:
        raise BiographyRejected("Fermat test did not pass")

    score = bio.entropy_nist_score
    # strict=True (key generation): threshold 0.85
    # strict=False (decryption): threshold 0.50
    # Two-tier: generation enforces quality, decryption prevents legacy lockout
    threshold = BIOGRAPHY_SCORE_THRESHOLD if strict else BIOGRAPHY_SCORE_SOFT
    if score < threshold:
        raise BiographyRejected(f"NIST entropy score {score:.4f} below threshold {threshold}")
    return score
