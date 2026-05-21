import os
from phantom.core.primes.csprng import nist_frequency_score, nist_runs_score, combined_entropy_score

def test_freq_all_zeros(): assert nist_frequency_score(bytes(1000)) < 0.5
def test_freq_all_ones(): assert nist_frequency_score(bytes([0xFF]*1000)) < 0.5
def test_runs_all_zeros(): assert nist_runs_score(bytes(1000)) < 0.5
def test_combined_all_zeros(): assert combined_entropy_score(bytes(2000)) < 0.5
def test_combined_os_urandom():
    scores = [combined_entropy_score(os.urandom(2000)) for _ in range(5)]
    assert sum(scores)/len(scores) > 0.0
