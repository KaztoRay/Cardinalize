"""Draft a bug-bounty submission from a finding.

Hard rule: only ``CONFIRMED`` findings may be drafted. Submitting unverified or
plausible findings to a platform damages signal/reputation — exactly what the
verification layer exists to prevent — so this refuses anything else.
"""

from __future__ import annotations

from cardinalize.models import Finding, VerificationStatus
from cardinalize.verification.evidence_store import EvidenceStore


class SubmissionDraft:
    def __init__(self, title: str, markdown: str, finding: Finding) -> None:
        self.title = title
        self.markdown = markdown
        self.finding = finding


def draft_submission(
    finding: Finding,
    store: EvidenceStore,
    program_name: str | None = None,
) -> SubmissionDraft:
    if finding.status is not VerificationStatus.CONFIRMED:
        raise ValueError(
            f"refusing to draft submission for non-CONFIRMED finding "
            f"(status={finding.status.value}); verify it first"
        )

    ev_lines = []
    for eid in finding.evidence_ids:
        ev = store.get(eid)
        if ev is not None:
            ev_lines.append(f"- `{ev.id}` ({ev.kind.value}, sha256={ev.sha256}): {ev.summary}")
    repro = "\n".join(f"{i}. {s}" for i, s in enumerate(finding.repro_steps, 1)) or "_see evidence_"

    header = f"[{finding.severity.value.upper()}] {finding.title}"
    md = f"""# {header}

**Program:** {program_name or "—"}
**Target:** {finding.target.value}
**Weakness:** {finding.vuln_class}{f" ({finding.cwe})" if finding.cwe else ""}
**CVSS:** {finding.cvss_vector or "—"}
**Verification:** {finding.status.value} · confidence {finding.confidence} · reproduced {finding.reproductions}×

## Summary
{finding.hypothesis}

## Steps to reproduce
{repro}

## Evidence
{chr(10).join(ev_lines) or "_none_"}

## Impact
{finding.hypothesis}

## Remediation
{finding.remediation or "_to be advised_"}

---
_Drafted by Cardinalize. Every claim above is backed by the cited, reproduced evidence; this
finding passed deterministic multi-gate verification (not model assertion)._
"""
    return SubmissionDraft(title=header, markdown=md, finding=finding)
