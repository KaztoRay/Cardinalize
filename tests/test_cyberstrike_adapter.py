"""CyberStrike adapter tests — inject a fake server, so no Bun/server/API key needed.

Verifies the Model-B contract: the adapter only runs against the given (guard-admitted)
target, surfaces CyberStrike's output as UNVERIFIED hypotheses (never trusted findings),
and degrades when no LLM provider is configured.
"""

import pytest

from cardinalize.engines.base import EngineNotWired
from cardinalize.engines.cyberstrike_adapter import CyberStrikeAdapter
from cardinalize.models import Action, Phase, RiskTier, Target, VerificationStatus


class FakeServer:
    def __init__(self, provider=True, messages=None):
        self._provider = provider
        self._messages = messages if messages is not None else []
        self.prompted = []

    def is_healthy(self):
        return True

    def has_provider(self):
        return self._provider

    def create_session(self):
        return "ses_test123"

    def prompt(self, session_id, text, provider_id, model_id, agent="cyberstrike"):
        self.prompted.append((session_id, text, provider_id, model_id, agent))
        return {"info": {"id": "msg_1"}, "parts": []}

    def messages(self, session_id):
        return self._messages


def _action(kind="scan", phase=Phase.VULN_HYPOTHESIS):
    return Action(engine="cyberstrike", kind=kind, risk=RiskTier.INTRUSIVE,
                  target=Target(value="app.example.com"), phase=phase)


def test_no_provider_degrades():
    ad = CyberStrikeAdapter(server=FakeServer(provider=False),
                            provider_id="anthropic", model_id="claude-x")
    with pytest.raises(EngineNotWired):
        ad.execute(_action())


def test_missing_model_degrades():
    ad = CyberStrikeAdapter(server=FakeServer(provider=True))  # no provider_id/model_id
    with pytest.raises(EngineNotWired):
        ad.execute(_action())


def test_runs_against_given_target_and_extracts_hypotheses():
    messages = [{
        "parts": [{
            "tool": "vulnerability_add",
            "state": {"output": {
                "title": "Reflected XSS in q param",
                "class": "xss",
                "severity": "high",
                "cwe": "CWE-79",
                "description": "q parameter reflected unencoded",
            }},
        }],
    }]
    srv = FakeServer(provider=True, messages=messages)
    ad = CyberStrikeAdapter(server=srv, provider_id="anthropic", model_id="claude-opus-5-5")
    res = ad.execute(_action())

    assert res.ok is True
    # only the admitted target was used
    assert srv.prompted[0][0] == "ses_test123"
    assert "app.example.com" in srv.prompted[0][1]
    # output surfaced as an UNVERIFIED hypothesis, not a trusted finding
    assert len(res.hypotheses) == 1
    h = res.hypotheses[0]
    assert h.vuln_class == "xss"
    assert h.cwe == "CWE-79"
    assert h.status is VerificationStatus.UNVERIFIED
    assert h.is_reportable is False
    assert len(res.evidence) == 1


def test_non_vuln_parts_ignored():
    messages = [{"parts": [{"tool": "bash", "state": {"output": {"stdout": "ls"}}}]}]
    ad = CyberStrikeAdapter(server=FakeServer(provider=True, messages=messages),
                            provider_id="p", model_id="m")
    res = ad.execute(_action())
    assert res.hypotheses == []
