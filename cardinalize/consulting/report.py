"""Consulting-grade engagement report.

Builds a client-facing deliverable from CONFIRMED findings: executive summary, risk
matrix, per-finding detail (evidence + compliance control refs + remediation), a
remediation roadmap (SLA-ordered), a retest plan, and an appendix listing unconfirmed
items separately so they are never mistaken for vulnerabilities.

Everything is deterministic Markdown assembled from the findings, the ComplianceMapper
and the RemediationTracker — no LLM is required (an optional narrative can be layered on
later via the advisory module). This keeps the headline results grounded and reproducible.
"""

from __future__ import annotations

from dataclasses import dataclass

from cardinalize.consulting.compliance import ComplianceMapper, map_finding
from cardinalize.consulting.remediation import RemediationTracker
from cardinalize.models import Finding, Severity, VerificationStatus
from cardinalize.verification.evidence_store import EvidenceStore

_SEV_ORDER = {
    Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4,
}
_SEV_LABEL = {
    Severity.CRITICAL: "Critical", Severity.HIGH: "High", Severity.MEDIUM: "Medium",
    Severity.LOW: "Low", Severity.INFO: "Informational",
}


@dataclass
class ConsultingReport:
    engagement_id: str
    client: str
    markdown: str
    confirmed_count: int
    severity_counts: dict[str, int]


def build_consulting_report(
    findings: list[Finding],
    store: EvidenceStore,
    engagement_id: str,
    client: str,
    *,
    tracker: RemediationTracker | None = None,
    mapper: ComplianceMapper | None = None,
    prepared_by: str = "Cardinalize",
) -> ConsultingReport:
    mapper = mapper or ComplianceMapper()
    confirmed = sorted(
        [f for f in findings if f.status is VerificationStatus.CONFIRMED],
        key=lambda f: _SEV_ORDER[f.severity],
    )
    tracker = tracker or RemediationTracker.from_findings(confirmed)
    unconfirmed = [
        f for f in findings
        if f.status in (VerificationStatus.PLAUSIBLE, VerificationStatus.UNVERIFIED)
    ]

    sev_counts = {lbl: 0 for lbl in _SEV_LABEL.values()}
    for f in confirmed:
        sev_counts[_SEV_LABEL[f.severity]] += 1

    L: list[str] = []
    L += _header(engagement_id, client, prepared_by)
    L += _exec_summary(confirmed, sev_counts)
    L += _risk_matrix(sev_counts)
    L += _findings_detail(confirmed, store, mapper)
    L += _compliance_section(confirmed, mapper)
    L += _remediation_roadmap(confirmed, tracker)
    L += _retest_plan(confirmed)
    L += _appendix_unconfirmed(unconfirmed)

    return ConsultingReport(
        engagement_id=engagement_id,
        client=client,
        markdown="\n".join(L) + "\n",
        confirmed_count=len(confirmed),
        severity_counts=sev_counts,
    )


def _header(engagement_id: str, client: str, prepared_by: str) -> list[str]:
    return [
        f"# Security Assessment Report — {client}",
        "",
        f"- **Engagement**: `{engagement_id}`",
        f"- **Prepared by**: {prepared_by}",
        "- **Confidentiality**: This report contains sensitive security information. "
        "Restrict distribution to authorized recipients.",
        "",
        "> Only **CONFIRMED** findings — each reproduced against observed evidence by "
        "Cardinalize's verifier — are presented as vulnerabilities. Unconfirmed items are "
        "listed separately in the appendix and are **not** vetted vulnerabilities.",
        "",
    ]


def _exec_summary(confirmed: list[Finding], sev_counts: dict[str, int]) -> list[str]:
    total = len(confirmed)
    headline = ", ".join(f"{sev_counts[s]} {s}" for s in ("Critical", "High", "Medium", "Low")
                         if sev_counts[s])
    worst = _SEV_LABEL[confirmed[0].severity] if confirmed else "None"
    return [
        "## Executive summary",
        "",
        f"Cardinalize confirmed **{total}** vulnerabilit{'y' if total == 1 else 'ies'} in scope"
        + (f" ({headline})." if headline else "."),
        f"The highest-severity confirmed issue is rated **{worst}**." if confirmed
        else "No vulnerabilities passed verification in this engagement.",
        "",
        "Each confirmed issue below carries reproducible evidence, indicative compliance "
        "control references, and a prioritized remediation action. The remediation roadmap "
        "orders fixes by severity-based SLA; the retest plan defines how each fix will be "
        "re-verified.",
        "",
    ]


def _risk_matrix(sev_counts: dict[str, int]) -> list[str]:
    rows = [f"| {s} | {sev_counts[s]} |" for s in
            ("Critical", "High", "Medium", "Low", "Informational")]
    return ["## Risk overview", "", "| Severity | Confirmed |", "|----------|-----------|", *rows, ""]


def _findings_detail(
    confirmed: list[Finding], store: EvidenceStore, mapper: ComplianceMapper
) -> list[str]:
    L = ["## Confirmed findings", ""]
    if not confirmed:
        return L + ["_No findings passed verification._", ""]
    for n, f in enumerate(confirmed, 1):
        L += [
            f"### {n}. [{_SEV_LABEL[f.severity]}] {f.title}",
            f"- **Target**: `{f.target.value}`",
            f"- **Class**: {f.vuln_class}" + (f" ({f.cwe})" if f.cwe else ""),
            f"- **Verification**: {f.status.value}, confidence {f.confidence}, "
            f"reproduced {f.reproductions}×",
        ]
        if f.cvss_vector:
            L.append(f"- **CVSS**: {f.cvss_vector}")
        refs = map_finding(f)
        if refs:
            L.append("- **Compliance**: " + "; ".join(r.cite() for r in refs))
        L.append("- **Evidence**:")
        ev_lines = [f"  - `{e.id}` {e.kind.value}: {e.summary}"
                    for e in (store.get(eid) for eid in f.evidence_ids) if e]
        L += ev_lines or ["  - _none recorded_"]
        if f.repro_steps:
            L += ["- **Reproduction**:", *[f"  {i}. {s}" for i, s in enumerate(f.repro_steps, 1)]]
        L.append(f"- **Remediation**: {f.remediation or '_see roadmap_'}")
        L.append("")
    return L


def _compliance_section(confirmed: list[Finding], mapper: ComplianceMapper) -> list[str]:
    L = ["## Compliance gap analysis", "", mapper.coverage_note(), ""]
    gaps = mapper.all_gaps(confirmed)
    for fw, gap in gaps.items():
        if not gap.controls_with_findings:
            continue
        L.append(f"### {fw}")
        L.append("")
        L.append("| Control | Findings |")
        L.append("|---------|----------|")
        for ctrl, fids in sorted(gap.controls_with_findings.items()):
            L.append(f"| {ctrl} | {len(fids)} |")
        L.append("")
    unmapped = gaps[next(iter(gaps))].unmapped_findings if gaps else []
    if unmapped:
        L += [f"_{len(unmapped)} confirmed finding(s) are outside the curated mapping table "
              "and were not assigned a control (listed to avoid a guessed mapping)._", ""]
    return L


def _remediation_roadmap(confirmed: list[Finding], tracker: RemediationTracker) -> list[str]:
    L = ["## Remediation roadmap", "",
         "Fixes are prioritized by a severity-based SLA (Critical 7d · High 30d · Medium 90d · "
         "Low 180d from the report date).", "",
         "| # | Finding | Severity | Target by | Owner |",
         "|---|---------|----------|-----------|-------|"]
    for n, f in enumerate(confirmed, 1):
        item = tracker.get(f.id)
        due = item.due_date.isoformat() if item and item.due_date else "—"
        owner = (item.owner if item and item.owner else "unassigned")
        L.append(f"| {n} | {f.title} | {_SEV_LABEL[f.severity]} | {due} | {owner} |")
    s = tracker.summary()
    L += ["", f"**Posture**: {s['open']} open / {s['closed']} closed / {s['overdue']} overdue.", ""]
    return L


def _retest_plan(confirmed: list[Finding]) -> list[str]:
    return [
        "## Retest plan",
        "",
        "Each fix will be re-verified by Cardinalize using the same evidence-grounded "
        "procedure that confirmed the finding. A fix is accepted only when the original "
        "attack no longer reproduces (`retest_passed`); a reproduction marks it "
        "`retest_failed` and the item stays open.",
        "",
        *[f"- [ ] Retest: {f.title} (`{f.target.value}`)" for f in confirmed],
        "",
    ]


def _appendix_unconfirmed(unconfirmed: list[Finding]) -> list[str]:
    if not unconfirmed:
        return []
    L = ["## Appendix A — Unconfirmed items (NOT vetted vulnerabilities)", "",
         "These were surfaced by the engines but did **not** pass Cardinalize's "
         "verification. They are provided for analyst awareness only.", ""]
    for f in unconfirmed:
        L.append(f"- [{f.status.value}] {f.title} ({f.vuln_class}) — `{f.target.value}`")
    L.append("")
    return L
