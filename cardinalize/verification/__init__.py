"""Verification & evidence layer — Cardinalize's anti-hallucination core.

Guiding rule: **the LLM proposes hypotheses; a deterministic verifier decides.**
A :class:`~cardinalize.models.Finding` can only become ``CONFIRMED`` by passing
reproducible, evidence-backed verification here — never because a model said so.
"""

from cardinalize.verification.evidence_store import EvidenceStore
from cardinalize.verification.verifier import (
    GateResult,
    VerificationProbe,
    Verifier,
    VerifyConfig,
)

__all__ = [
    "EvidenceStore",
    "GateResult",
    "VerificationProbe",
    "Verifier",
    "VerifyConfig",
]
