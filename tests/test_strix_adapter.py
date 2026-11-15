"""strix adapter tests — inject a fake runner, so no Docker/strix/LLM key needed.

Verifies the Model-B contract: the adapter only runs against the given (guard-admitted)
target, turns strix's ``vulnerabilities.json`` items into UNVERIFIED hypotheses (never
trusted findings), attaches strix's own ``evidence`` as a POC_RESULT artifact, and
degrades cleanly when strix or an LLM is unavailable.
"""

import pytest

from cardinalize.engines.base import EngineNotWired
from cardinalize.engines.strix_adapter import StrixAdapter
from cardinalize.engines.strix_runner import StrixRunResult
from cardinalize.models import (
    Action,
    EvidenceKind,
    Phase,
    RiskTier,
    Target,
    VerificationStatus,
)


class FakeRunner:
    def __init__(self, *, avail=True, llm=True, result=None, raises=None):
        self._avail = avail
        self._llm = llm
        self._result = result
        self._raises = raises
        self.ran = []

    def available(self):
        return self._avail

    def has_llm(self):
        return self._llm

    def run(self, target, *, instruction=None, fail_on=None):
        self.ran.append((target, instruction, fail_on))
        if self._raises:
            raise self._raises
        return self._result


def _action(kind="scan", phase=Phase.EXPLOIT, target="app.example.com", **params):
    return Action(
        engine="strix",
        kind=kind,
        risk=RiskTier.EXPLOIT,
        target=Target(value=target),
        phase=phase,
        params=params,
    )


def test_unavailable_degrades():
    ad = StrixAdapter(runner=FakeRunner(avail=False))
    with pytest.raises(EngineNotWired):
        ad.execute(_action())


def test_no_llm_degrades():
    ad = StrixAdapter(runner=FakeRunner(avail=True, llm=False))
    with pytest.raises(EngineNotWired):
        ad.execute(_action())


def test_runs_against_given_target_and_extracts_unverified_hypotheses():
    result = StrixRunResult(
        run_name="cardinalize-abc123",
        target="app.example.com",
        vulnerabilities=[
            {
                "id": "vuln_1",
                "title": "SQL injection in id param",
                "description": "id param concatenated into query",
                "severity": "high",
                "cwe": "89",
                "cvss": "7.5",
                "evidence": "' OR 1=1-- returned all rows (HTTP 200, 1043 rows)",
            }
        ],
        sarif={"version": "2.1.0", "runs": []},
        run_record={"status": "completed"},
    )
    runner = FakeRunner(result=result)
    ad = StrixAdapter(runner=runner)
    res = ad.execute(_action(instruction="focus on auth", fail_on="high"))

    assert res.ok is True
    # only the admitted target was used, with our params forwarded
    assert runner.ran == [("app.example.com", "focus on auth", "high")]
    # one UNVERIFIED hypothesis, never reportable yet
    assert len(res.hypotheses) == 1
    h = res.hypotheses[0]
    assert h.vuln_class == "89" or h.cwe == "CWE-89"
    assert h.cwe == "CWE-89"
    assert h.severity.value == "high"
    assert h.status is VerificationStatus.UNVERIFIED
    assert h.is_reportable is False
    # strix's own evidence is attached as a POC_RESULT artifact and cited
    assert h.evidence_ids
    poc = [e for e in res.evidence if e.kind is EvidenceKind.POC_RESULT]
    assert poc and poc[0].id in h.evidence_ids


def test_empty_run_yields_no_hypotheses():
    result = StrixRunResult(run_name="r", target="app.example.com", vulnerabilities=[])
    ad = StrixAdapter(runner=FakeRunner(result=result))
    res = ad.execute(_action())
    assert res.ok is True
    assert res.hypotheses == []
    # the run itself is still captured as command-output evidence
    assert any(e.kind is EvidenceKind.COMMAND_OUTPUT for e in res.evidence)
