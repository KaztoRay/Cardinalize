"""Security-consulting layer for Cardinalize.

Turns CONFIRMED, evidence-grounded findings into client-facing consulting deliverables:

- ``compliance`` — map findings to control frameworks (OWASP Top 10 / ASVS, PCI-DSS,
  ISO/IEC 27001, NIST) and compute a gap analysis. Uses only well-established CWE→control
  mappings and is explicit about coverage limits (no invented controls).
- ``remediation`` — a remediation tracking model (owner, due date, SLA by severity,
  status, retest) over findings.
- ``report`` — a consulting-grade engagement report (executive summary, risk matrix,
  per-finding detail with remediation + compliance, remediation roadmap, retest plan).
- ``advisory`` — an LLM-backed advisory assistant that answers security questions
  grounded strictly in the engagement's findings/evidence (anti-hallucination: it cites
  finding/evidence IDs and declines when the engagement data does not support an answer).

Design rule inherited from the rest of Cardinalize: consulting deliverables are built
from CONFIRMED findings by default; anything unconfirmed is clearly labelled and never
presented as a vulnerability.
"""

from cardinalize.consulting.compliance import (
    ComplianceMapper,
    ControlRef,
    GapAnalysis,
    map_finding,
)
from cardinalize.consulting.remediation import (
    RemediationItem,
    RemediationStatus,
    RemediationTracker,
)
from cardinalize.consulting.report import ConsultingReport, build_consulting_report

__all__ = [
    "ComplianceMapper",
    "ControlRef",
    "GapAnalysis",
    "map_finding",
    "RemediationItem",
    "RemediationStatus",
    "RemediationTracker",
    "ConsultingReport",
    "build_consulting_report",
]
