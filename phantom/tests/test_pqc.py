import os
import hashlib
import pytest

from phantom.core.crypto.pqc import PQC_AVAILABLE

skip_no_pqc = pytest.mark.skipif(not PQC_AVAILABLE, reason="liboqs not installed")


def test_pqc_available_flag():
    """PQC_AVAILABLE is always a bool, regardless of whether liboqs is installed."""
    assert isinstance(PQC_AVAILABLE, bool)


def test_pqc_unavailable_raises_runtime_error():
    """If PQC_AVAILABLE is False, all PQC functions raise RuntimeError."""
    if PQC_AVAILABLE:
        pytest.skip("liboqs is available — skip unavailability test")
    from phantom.core.crypto.pqc import kyber_keygen, kyber_encapsulate, kyber_decapsulate
    with pytest.raises(RuntimeError, match="PQC disabled"):
        kyber_keygen()
    with pytest.raises(RuntimeError, match="PQC disabled"):
        kyber_encapsulate(b"\x00" * 1184)
    with pytest.raises(RuntimeError, match="PQC disabled"):
        kyber_decapsulate(b"\x00" * 2400, b"\x00" * 1088)


@skip_no_pqc
def test_kyber_keygen_sizes():
    from phantom.core.crypto.pqc import kyber_keygen
    pub, sec = kyber_keygen()
    assert len(pub) == 1184   # Kyber-768 public key
    assert len(sec) == 2400   # Kyber-768 secret key


@skip_no_pqc
def test_kyber_encap_decap():
    from phantom.core.crypto.pqc import kyber_keygen, kyber_encapsulate, kyber_decapsulate
    pub, sec = kyber_keygen()
    ct, ss1 = kyber_encapsulate(pub)
    ss2 = kyber_decapsulate(sec, ct)
    assert ss1 == ss2
    assert len(ss1) == 32


# The hybrid combiner is pure hashing — it needs no liboqs and is tested
# unconditionally. It binds the classical + PQ shared secrets to the v3
# transcript hash (not the demolished v1 biography commitment).

def test_hybrid_key_properties():
    from phantom.core.crypto.pqc import hybrid_session_key
    classical = os.urandom(32)
    kyber = os.urandom(32)
    transcript_hash = os.urandom(32)
    h = hybrid_session_key(classical, kyber, transcript_hash)
    assert len(h) == 32
    assert h != classical
    assert h != kyber
    assert h != hashlib.sha3_256(classical + kyber).digest()


def test_different_transcript_different_hybrid_key():
    from phantom.core.crypto.pqc import hybrid_session_key
    classical, kyber = os.urandom(32), os.urandom(32)
    h1 = hybrid_session_key(classical, kyber, os.urandom(32))
    h2 = hybrid_session_key(classical, kyber, os.urandom(32))
    assert h1 != h2
