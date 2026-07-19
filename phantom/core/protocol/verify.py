"""
Generation-binding verification gate.

Replaces the old NIST-score biography gate (which was unsound against
kleptographic subversion — YY96/BPR14). Verification here is *recomputation*:
the public keys are recomputed from the committed entropy commitments and the
beacon, so acceptance is a cryptographic fact, not a statistical judgement.
"""
from phantom.core.provenance.transcript import (
    verify_transcript,
    TranscriptRejected,
)

__all__ = ["verify_transcript", "TranscriptRejected"]
