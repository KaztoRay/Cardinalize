"""Consulting layer tests — compliance mapping, remediation tracking, report, advisory.

All deterministic except advisory, which injects a fake completer (no LLM/API key).
"""

from datetime import date, timedelta

from cardinalize.consulting.advisory import AdvisoryAssistant
from cardinalize.consulting.compliance import ComplianceMapper, map_finding
from cardinalize.consulting.remediation import (
    RemediationStatus,
    RemediationTracker,
)
from cardinalize.consulting.report import build_consulting_report
from cardinalize.models import (
    Evidence,
    EvidenceKind,
    Finding,
    Severity,
    Target,
    VerificationStatus,
)
from cardinalize.verification.evidence_store import EvidenceStore


def _confirmed(title, vuln_class, sev, cwe=None, ev_ids=None):
    return Finding(
        title=title, vuln_class=vuln_class, cwe=cwe, severity=sev,
        target=Target(value="shop.example.com"),
        status=VerificationStatus.CONFIRMED, confidence=0.95, reproductions=3,
        evidence_ids=ev_ids or [],
    )


# -- compliance --------------------------------------------------------------- #
def test_map_finding_by_cwe():
    f = _confirmed("SQLi in id", "sqli", Severity.HIGH, cwe="CWE-89")
    refs = map_finding(f)
    assert any(r.framework == "owasp_top10_2021" and r.control_id == "A03:2021" for r in refs)
    assert any(r.framework == "owasp_asvs_40" for r in refs)


def test_map_finding_by_class_without_cwe():
    f = _confirmed("Reflected XSS", "xss", Severity.MEDIUM)  # no cwe -> class alias
    refs = map_finding(f)
    assert any(r.control_id == "A03:2021" for r in refs)


def test_unmapped_class_is_not_guessed():
    f = _confirmed("Weird thing", "quantum_entanglement", Severity.LOW)
    assert map_finding(f) == []


def test_gap_analysis_counts_affected_controls_and_unmapped():
    findings = [
        _confirmed("SQLi", "sqli", Severity.HIGH, cwe="CWE-89"),
        _confirmed("XSS", "xss", Severity.MEDIUM, cwe="CWE-79"),
        _confirmed("Mystery", "mystery", Severity.LOW),
    ]
    mapper = ComplianceMapper()
    gap = mapper.gap_analysis(findings, "owasp_top10_2021")
    assert "A03:2021" in gap.controls_with_findings
    assert len(gap.controls_with_findings["A03:2021"]) == 2  # sqli + xss both A03
    assert len(gap.unmapped_findings) == 1


# -- remediation -------------------------------------------------------------- #
def test_sla_due_dates_by_severity():
    t = RemediationTracker()
    crit = t.add(_confirmed("c", "sqli", Severity.CRITICAL))
    low = t.add(_confirmed("l", "xss", Severity.LOW))
    assert crit.due_date == crit.opened_on + timedelta(days=7)
    assert low.due_date == low.opened_on + timedelta(days=180)


def test_overdue_and_retest_summary():
    t = RemediationTracker()
    f1 = _confirmed("c", "sqli", Severity.CRITICAL)
    f2 = _confirmed("h", "xss", Severity.HIGH)
    i1 = t.add(f1)
    t.add(f2)
    # force f1 overdue
    i1.opened_on = date.today() - timedelta(days=30)
    i1.due_date = date.today() - timedelta(days=23)
    t.set_status(f2.id, RemediationStatus.RETEST_PASSED, retest_note="fix holds")
    s = t.summary()
    assert s["total"] == 2
    assert s["overdue"] == 1
    assert s["retest_pass_rate"] == 1.0
    assert s["closed"] == 1  # retest_passed is closed


# -- report ------------------------------------------------------------------- #
def test_consulting_report_only_confirmed_in_headline():
    store = EvidenceStore()
    ev = Evidence(kind=EvidenceKind.HTTP_EXCHANGE, summary="' OR 1=1 dumped rows")
    store.add(ev)
    confirmed = _confirmed("SQLi in id", "sqli", Severity.CRITICAL, cwe="CWE-89", ev_ids=[ev.id])
    unverified = Finding(
        title="Maybe SSRF", vuln_class="ssrf", severity=Severity.HIGH,
        target=Target(value="shop.example.com"), status=VerificationStatus.UNVERIFIED,
    )
    rep = build_consulting_report(
        [confirmed, unverified], store, engagement_id="eng_1", client="Acme Corp"
    )
    md = rep.markdown
    assert rep.confirmed_count == 1
    assert "Acme Corp" in md
    assert "Executive summary" in md
    assert "A03:2021" in md                      # compliance mapping present
    assert "Remediation roadmap" in md
    assert "Retest plan" in md
    # unverified item is NOT in the confirmed section, only in the appendix
    assert "Maybe SSRF" in md
    assert md.index("Confirmed findings") < md.index("Maybe SSRF")
    assert "Appendix A" in md


# -- advisory ----------------------------------------------------------------- #
def test_advisory_is_grounded_and_cites_findings():
    captured = {}

    def fake_completer(system, user):
        captured["system"] = system
        captured["user"] = user
        # a well-behaved model cites the finding id it used
        fid = [ln for ln in user.splitlines() if ln.strip().startswith("- find_")]
        the_id = fid[0].split()[1] if fid else "find_x"
        return f"The confirmed SQL injection [{the_id}] is the top priority; parameterize queries."

    f = _confirmed("SQLi in id", "sqli", Severity.CRITICAL, cwe="CWE-89")
    adv = AdvisoryAssistant([f], completer=fake_completer)
    ans = adv.ask("What should we fix first?")

    assert "ENGAGEMENT DATA" in captured["user"]
    assert "Never invent" in captured["system"]           # anti-hallucination prompt
    assert f.id in ans.context_finding_ids
    assert f.id in ans.cited_finding_ids                  # the answer cited the real finding
