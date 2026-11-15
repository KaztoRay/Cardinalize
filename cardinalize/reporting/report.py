"""Build an engagement report. By default only CONFIRMED findings are presented as
vulnerabilities; PLAUSIBLE/UNVERIFIED are listed separately and clearly labeled, and
REFUTED are omitted. This keeps false positives out of the headline results.
"""

from __future__ import annotations

from cardinalize.models import Finding, Severity, VerificationStatus
from cardinalize.verification.evidence_store import EvidenceStore

_SEV_ORDER = {
    Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
    Severity.LOW: 3, Severity.INFO: 4,
}


def build_report(
    findings: list[Finding],
    store: EvidenceStore,
    engagement_id: str,
    include_unconfirmed: bool = True,
) -> str:
    confirmed = sorted(
        [f for f in findings if f.status is VerificationStatus.CONFIRMED],
        key=lambda f: _SEV_ORDER[f.severity],
    )
    plausible = [f for f in findings if f.status is VerificationStatus.PLAUSIBLE]
    unverified = [f for f in findings if f.status is VerificationStatus.UNVERIFIED]

    lines = [
        f"# Cardinalize engagement report — {engagement_id}",
        "",
        f"- Confirmed vulnerabilities: **{len(confirmed)}**",
        f"- Plausible (not confirmed): {len(plausible)}",
        f"- Unverified hypotheses: {len(unverified)}",
        "",
        "## Confirmed findings",
        "",
    ]
    if not confirmed:
        lines.append("_No findings passed verification._")
    for f in confirmed:
        lines += _finding_block(f, store)

    if include_unconfirmed and (plausible or unverified):
        lines += ["", "## Not confirmed (for analyst review — NOT vetted)", ""]
        for f in plausible + unverified:
            lines.append(
                f"- [{f.status.value}] {f.title} ({f.vuln_class}, conf={f.confidence}) "
                f"— {f.target.value}"
            )
    return "\n".join(lines) + "\n"


def _finding_block(f: Finding, store: EvidenceStore) -> list[str]:
    ev = []
    for eid in f.evidence_ids:
        e = store.get(eid)
        if e:
            ev.append(f"  - `{e.id}` {e.kind.value}: {e.summary}")
    block = [
        f"### [{f.severity.value.upper()}] {f.title}",
        f"- Target: `{f.target.value}`",
        f"- Class: {f.vuln_class}{f' ({f.cwe})' if f.cwe else ''}",
        f"- Verification: {f.status.value}, confidence {f.confidence}, reproduced {f.reproductions}×",
    ]
    if f.cvss_vector:
        block.append(f"- CVSS: {f.cvss_vector}")
    block += ["- Evidence:", *(ev or ["  - _none_"])]
    if f.remediation:
        block.append(f"- Remediation: {f.remediation}")
    block.append("")
    return block
