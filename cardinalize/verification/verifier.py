"""The verifier: turns a hypothesis into a graded, evidence-backed finding.

Pipeline for a candidate finding:
    1. citation check      — cited evidence must exist (else hallucination → not confirmable)
    2. reproducibility loop — run the probe's baseline→attack→differential N times
    3. adversarial step     — an optional disconfirmer tries to REFUTE the candidate
    4. grading              — deterministic rule sets status + confidence (never the LLM)

A :class:`VerificationProbe` is what an engine adapter supplies. It must produce a
*differential* between a benign baseline and the attack — the differential, not the
model's opinion, is the signal.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from pydantic import BaseModel, Field

from cardinalize.models import (
    Evidence,
    EvidenceKind,
    Finding,
    VerificationStatus,
)
from cardinalize.verification.evidence_store import EvidenceStore


class GateResult(BaseModel):
    """Outcome of one baseline→attack→differential run."""

    triggered: bool                 # did the attack produce a materially different result?
    strength: float = 0.0           # 0..1 how strong/clean the differential is
    detail: str = ""
    baseline: dict = Field(default_factory=dict)
    attack: dict = Field(default_factory=dict)


class VerificationProbe(ABC):
    """Supplied by an engine adapter. Deterministically tests one candidate.

    Implementations MUST actually interact with the target (within the safety
    guard) and compare a benign baseline to the attack. No LLM judgment here.
    """

    @abstractmethod
    def run_gate(self) -> GateResult: ...


class Disconfirmer(ABC):
    """Adversarial step: actively try to show the candidate is a false positive.

    Returns (refuted, reason). May be LLM-driven to GENERATE counter-tests, but the
    refutation must be grounded in a concrete counter-observation it returns.
    """

    @abstractmethod
    def try_refute(self, finding: Finding, gates: list[GateResult]) -> tuple[bool, str]: ...


class VerifyConfig(BaseModel):
    reproductions: int = 3            # independent attack runs required
    min_success_ratio: float = 1.0   # fraction that must trigger to CONFIRM (default: all)
    min_strength: float = 0.5        # minimum differential strength to count a trigger
    plausible_ratio: float = 0.34    # below confirm but above this ⇒ PLAUSIBLE


class Verifier:
    def __init__(self, store: EvidenceStore, config: VerifyConfig | None = None) -> None:
        self.store = store
        self.config = config or VerifyConfig()

    def verify(
        self,
        finding: Finding,
        probe: VerificationProbe | None = None,
        disconfirmer: Disconfirmer | None = None,
    ) -> Finding:
        cfg = self.config

        # 1. citation integrity. A finding that cites missing evidence is a hallucination.
        if finding.evidence_ids:
            ok, missing = self.store.validate_citations(finding)
            if not ok:
                return finding.model_copy(update={
                    "status": VerificationStatus.REFUTED,
                    "confidence": 0.0,
                    "refutation": f"cites non-existent evidence {missing} (hallucinated citation)",
                })

        # Without a probe we cannot prove anything: stay at best PLAUSIBLE, never CONFIRMED.
        if probe is None:
            status = (
                VerificationStatus.PLAUSIBLE
                if finding.evidence_ids
                else VerificationStatus.UNVERIFIED
            )
            return finding.model_copy(update={"status": status, "confidence": 0.0})

        # 2. reproducibility loop
        gates: list[GateResult] = []
        triggers = 0
        new_evidence_ids: list[str] = []
        for i in range(cfg.reproductions):
            gate = probe.run_gate()
            gates.append(gate)
            counted = gate.triggered and gate.strength >= cfg.min_strength
            if counted:
                triggers += 1
            ev = Evidence(
                kind=EvidenceKind.DIFF,
                summary=f"verification gate {i + 1}/{cfg.reproductions}: "
                        f"{'TRIGGERED' if counted else 'no-trigger'} (strength={gate.strength:.2f})",
                data={"baseline": gate.baseline, "attack": gate.attack, "detail": gate.detail},
            )
            new_evidence_ids.append(self.store.add(ev))

        ratio = triggers / cfg.reproductions if cfg.reproductions else 0.0
        mean_strength = sum(g.strength for g in gates) / len(gates) if gates else 0.0

        # 3. adversarial disconfirmation
        refuted, refute_reason = (False, "")
        if disconfirmer is not None:
            refuted, refute_reason = disconfirmer.try_refute(finding, gates)

        # 4. deterministic grading — the LLM never reaches this decision
        all_evidence = finding.evidence_ids + new_evidence_ids
        if refuted:
            return finding.model_copy(update={
                "status": VerificationStatus.REFUTED,
                "confidence": 0.0,
                "evidence_ids": all_evidence,
                "reproductions": triggers,
                "refutation": refute_reason,
            })

        if ratio >= cfg.min_success_ratio and mean_strength >= cfg.min_strength:
            status = VerificationStatus.CONFIRMED
            confidence = round(min(1.0, 0.5 + 0.5 * mean_strength) * ratio, 3)
        elif ratio >= cfg.plausible_ratio:
            status = VerificationStatus.PLAUSIBLE
            confidence = round(0.4 * ratio * max(mean_strength, 0.1), 3)
        else:
            status = VerificationStatus.REFUTED
            confidence = 0.0

        return finding.model_copy(update={
            "status": status,
            "confidence": confidence,
            "evidence_ids": all_evidence,
            "reproductions": triggers,
            "refutation": None if status is not VerificationStatus.REFUTED
            else f"attack did not reproduce reliably (ratio={ratio:.2f}, strength={mean_strength:.2f})",
        })
