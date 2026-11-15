"""ARTEX adapter tests — inject a fake REST client, no running ARTEX/Postgres needed.

Verifies: the adapter creates a task and pins the admitted target into ARTEX's scope,
starts the planner, imports exploration-graph findings as UNVERIFIED hypotheses
(ARTEX's own 'confirmed' grade is NOT trusted), skips discarded findings, and captures
ARTEX's defensive artifacts as evidence.
"""

import pytest

from cardinalize.engines.artex_adapter import ArtexAdapter
from cardinalize.engines.base import EngineNotWired
from cardinalize.models import (
    Action,
    EvidenceKind,
    Phase,
    RiskTier,
    Target,
    VerificationStatus,
)


class FakeClient:
    def __init__(self, *, reachable=True, statuses=None, findings=None, defense=None):
        self._reachable = reachable
        self._statuses = list(statuses or ["done"])
        self._findings = findings if findings is not None else []
        self._defense = defense or {}
        self.created = None
        self.scoped = []
        self.controlled = []

    def is_reachable(self):
        return self._reachable

    def create_task(self, description, goal="", name=""):
        self.created = {"description": description, "goal": goal, "name": name}
        return {"id": "task_9", "status": "created"}

    def add_scope(self, task_id, host, kind="allow"):
        self.scoped.append((task_id, host, kind))
        return {}

    def control(self, task_id, action="start"):
        self.controlled.append((task_id, action))
        return {}

    def get_task(self, task_id):
        status = self._statuses.pop(0) if self._statuses else "done"
        return {"id": task_id, "status": status}

    def list_findings(self, task_id=None):
        return self._findings

    def get_finding_defense(self, fid):
        return self._defense


def _action(target="shop.example.com", **params):
    return Action(
        engine="artex",
        kind="task",
        risk=RiskTier.INTRUSIVE,
        target=Target(value=target),
        phase=Phase.VULN_HYPOTHESIS,
        params=params,
    )


def test_unreachable_degrades():
    ad = ArtexAdapter(client=FakeClient(reachable=False))
    with pytest.raises(EngineNotWired):
        ad.execute(_action())


def test_creates_scoped_task_and_imports_unverified_findings():
    findings = [
        {
            "id": "f1",
            "name": "Stored XSS in profile",
            "vulnclass": "xss",
            "severity": "high",
            "status": "confirmed",  # ARTEX says confirmed — Cardinalize must NOT trust it
            "summary": "name field renders unescaped",
            "evidence": "<script>alert(1)</script> persisted and executed",
        },
        {"id": "f2", "name": "dupe", "severity": "low", "status": "duplicate"},
    ]
    client = FakeClient(statuses=["done"], findings=findings, defense={"sigma": "rule..."})
    ad = ArtexAdapter(client=client, poll_interval=0)
    res = ad.execute(_action())

    assert res.ok is True
    # task created, admitted target pinned into ARTEX scope, planner started
    assert client.created is not None
    assert client.scoped == [("task_9", "shop.example.com", "allow")]
    assert client.controlled == [("task_9", "start")]
    # only the non-discarded finding imported, as UNVERIFIED (not ARTEX's 'confirmed')
    assert len(res.hypotheses) == 1
    h = res.hypotheses[0]
    assert h.vuln_class == "xss"
    assert h.severity.value == "high"
    assert h.status is VerificationStatus.UNVERIFIED
    assert h.is_reportable is False
    # evidence + defensive artifacts captured and cited
    assert h.evidence_ids
    assert any(e.kind is EvidenceKind.HTTP_EXCHANGE for e in res.evidence)
    assert any(
        e.kind is EvidenceKind.NOTE and "defense" in e.data for e in res.evidence
    )


def test_discarded_findings_skipped():
    findings = [
        {"id": "f1", "name": "fp", "severity": "medium", "status": "false_positive"},
        {"id": "f2", "name": "ign", "severity": "low", "status": "ignored"},
    ]
    ad = ArtexAdapter(client=FakeClient(findings=findings), poll_interval=0)
    res = ad.execute(_action())
    assert res.hypotheses == []
