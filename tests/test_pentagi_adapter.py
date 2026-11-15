"""Pentagi adapter tests — inject a fake GraphQL client, no running stack needed.

Verifies the Model-B contract: the adapter creates a flow only for the admitted
target, polls to a terminal status, and surfaces each completed task's narrative
``result`` as an UNVERIFIED hypothesis (never a trusted finding), with the task tree
captured as evidence.
"""

import pytest

from cardinalize.engines.base import EngineNotWired
from cardinalize.engines.pentagi_adapter import PentagiAdapter
from cardinalize.models import (
    Action,
    EvidenceKind,
    Phase,
    RiskTier,
    Target,
    VerificationStatus,
)


class FakeClient:
    def __init__(self, *, reachable=True, statuses=None, tasks=None):
        self._reachable = reachable
        self._statuses = list(statuses or ["finished"])
        self._tasks = tasks if tasks is not None else []
        self.created = []

    def is_reachable(self):
        return self._reachable

    def create_flow(self, model_provider, input_text):
        self.created.append((model_provider, input_text))
        return {"id": "flow_1", "title": "t", "status": "running"}

    def get_flow(self, flow_id):
        status = self._statuses.pop(0) if self._statuses else "finished"
        return {"id": flow_id, "status": status}

    def get_tasks(self, flow_id):
        return self._tasks


def _action(target="app.example.com", **params):
    return Action(
        engine="pentagi",
        kind="flow",
        risk=RiskTier.INTRUSIVE,
        target=Target(value=target),
        phase=Phase.EXPLOIT,
        params=params,
    )


def test_unreachable_degrades():
    ad = PentagiAdapter(client=FakeClient(reachable=False))
    with pytest.raises(EngineNotWired):
        ad.execute(_action())


def test_creates_flow_for_admitted_target_and_extracts_hypotheses():
    tasks = [
        {
            "id": "task_1",
            "title": "Auth testing",
            "status": "finished",
            "input": "test auth",
            "result": "Found IDOR on /api/users/{id}: changing id returns other users.",
            "subtasks": [],
        },
        {"id": "task_2", "title": "Empty", "status": "finished", "result": ""},
    ]
    client = FakeClient(statuses=["finished"], tasks=tasks)
    ad = PentagiAdapter(client=client, poll_interval=0, model_provider="anthropic")
    res = ad.execute(_action())  # no explicit instruction -> default embeds the target

    assert res.ok is True
    # only the admitted target was used, via the chosen provider
    assert client.created[0][0] == "anthropic"
    assert "app.example.com" in client.created[0][1]
    # one hypothesis (the empty-result task is skipped), UNVERIFIED and not reportable
    assert len(res.hypotheses) == 1
    h = res.hypotheses[0]
    assert "IDOR" in h.hypothesis
    assert h.status is VerificationStatus.UNVERIFIED
    assert h.is_reportable is False
    assert h.evidence_ids
    # task tree captured + per-task note evidence present
    assert any(e.kind is EvidenceKind.COMMAND_OUTPUT for e in res.evidence)
    assert any(e.kind is EvidenceKind.NOTE for e in res.evidence)


def test_polls_until_terminal():
    tasks = [{"id": "t", "title": "x", "status": "finished", "result": "done"}]
    client = FakeClient(statuses=["running", "running", "finished"], tasks=tasks)
    ad = PentagiAdapter(client=client, poll_interval=0)
    res = ad.execute(_action())
    assert res.ok is True
    # drained the running statuses before terminal
    assert client._statuses == []
