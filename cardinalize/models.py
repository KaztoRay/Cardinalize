"""Shared domain models used across every Cardinalize layer.

These are intentionally the *only* place the core vocabulary is defined so that the
safety, verification, engine-adapter, and reporting layers all agree on what a
Target, an Action, a piece of Evidence, and a Finding are.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #
class RiskTier(str, Enum):
    """Risk of an action — drives the approval gate.

    PASSIVE   : no packets to the target (OSINT, passive DNS, reading given source).
    ACTIVE    : benign interaction (port probe, crawl, fingerprint).
    INTRUSIVE : could affect the target (fuzzing, auth attempts, heavy scanning).
    EXPLOIT   : attempts to trigger/prove a vulnerability (payloads, PoC execution).
    """

    PASSIVE = "passive"
    ACTIVE = "active"
    INTRUSIVE = "intrusive"
    EXPLOIT = "exploit"

    @property
    def level(self) -> int:
        return {"passive": 0, "active": 1, "intrusive": 2, "exploit": 3}[self.value]


class Phase(str, Enum):
    RECON = "recon"
    VULN_HYPOTHESIS = "vuln_hypothesis"
    ATTACK_PATH = "attack_path"
    EXPLOIT = "exploit"
    VERIFY = "verify"
    REPORT = "report"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VerificationStatus(str, Enum):
    """Grading applied by the verification layer. The LLM never sets CONFIRMED."""

    UNVERIFIED = "unverified"   # a raw hypothesis, no verification run yet
    PLAUSIBLE = "plausible"     # some supporting evidence, not reproducibly proven
    CONFIRMED = "confirmed"     # passed multi-gate verification + reproduced
    REFUTED = "refuted"         # adversarial disconfirmation disproved it


class EvidenceKind(str, Enum):
    HTTP_EXCHANGE = "http_exchange"   # request/response pair
    COMMAND_OUTPUT = "command_output"
    POC_RESULT = "poc_result"         # a PoC script + its observed result
    SCREENSHOT = "screenshot"
    DIFF = "diff"                     # baseline vs attack differential
    FILE = "file"
    NOTE = "note"


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #
class Target(BaseModel):
    """A single thing under test. `value` is the raw host/ip/cidr/url string."""

    value: str
    kind: str = "unknown"  # host | ip | cidr | url | domain_wildcard
    note: str | None = None


# --------------------------------------------------------------------------- #
# Actions (what an agent wants to do — the unit the safety layer gates)
# --------------------------------------------------------------------------- #
class Action(BaseModel):
    id: str = Field(default_factory=lambda: _new_id("act"))
    engine: str                       # which adapter will run it
    kind: str                         # e.g. "port_scan", "http_request", "sqli_probe"
    risk: RiskTier
    target: Target
    phase: Phase = Phase.RECON
    description: str = ""
    params: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=_utcnow)


# --------------------------------------------------------------------------- #
# Evidence (the only thing a finding is allowed to be built on)
# --------------------------------------------------------------------------- #
class Evidence(BaseModel):
    id: str = Field(default_factory=lambda: _new_id("ev"))
    kind: EvidenceKind
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)  # raw payload/response/output
    source_action_id: str | None = None
    collected_at: datetime = Field(default_factory=_utcnow)
    sha256: str | None = None

    def sealed(self) -> "Evidence":
        """Return a copy with a content hash, making the artifact tamper-evident."""
        blob = f"{self.kind.value}|{self.summary}|{sorted(self.data.items())!r}"
        digest = hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()
        return self.model_copy(update={"sha256": digest})


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
class Finding(BaseModel):
    id: str = Field(default_factory=lambda: _new_id("find"))
    title: str
    vuln_class: str                       # e.g. "sqli", "ssrf", "idor"
    cwe: str | None = None                # e.g. "CWE-89"
    severity: Severity = Severity.INFO
    target: Target
    status: VerificationStatus = VerificationStatus.UNVERIFIED
    confidence: float = 0.0               # 0..1, set by the verifier, not the LLM
    reproductions: int = 0                # how many times independently reproduced
    evidence_ids: list[str] = Field(default_factory=list)
    hypothesis: str = ""                  # the LLM's claim (clearly separated)
    repro_steps: list[str] = Field(default_factory=list)
    cvss_vector: str | None = None
    remediation: str | None = None
    refutation: str | None = None         # why it was refuted, if REFUTED
    created_at: datetime = Field(default_factory=_utcnow)

    @property
    def is_reportable(self) -> bool:
        return self.status is VerificationStatus.CONFIRMED
