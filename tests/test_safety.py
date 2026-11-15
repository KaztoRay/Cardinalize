from datetime import datetime, timedelta, timezone

from cardinalize.models import Action, RiskTier, Target
from cardinalize.safety.approval import ApprovalGate, AutoDenyBackend
from cardinalize.safety.audit import AuditLog
from cardinalize.safety.authorization import EngagementAuthorization
from cardinalize.safety.guard import SafetyGuard
from cardinalize.safety.scope import ScopePolicy


def _engagement():
    now = datetime.now(timezone.utc)
    return EngagementAuthorization(
        engagement_id="t1",
        client="c",
        authorized_by="a",
        authorization_ref="ref:hash",
        scope_name="s",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=1),
        preauthorized_risk=[RiskTier.ACTIVE],  # passive+active auto, intrusive+exploit need approval
    )


def _guard(tmp_path):
    scope = ScopePolicy.from_lists(allow=["*.example.com"], deny=["admin.example.com"])
    return SafetyGuard(
        scope=scope,
        engagement=_engagement(),
        approval=ApprovalGate(AutoDenyBackend()),
        audit=AuditLog(tmp_path / "audit.jsonl"),
    )


def _action(host: str, risk: RiskTier, kind="probe"):
    return Action(engine="strix", kind=kind, risk=risk, target=Target(value=host))


def test_scope_allow_deny_default():
    s = ScopePolicy.from_lists(allow=["*.example.com"], deny=["admin.example.com"])
    assert s.is_in_scope(Target(value="https://app.example.com"))[0] is True
    assert s.is_in_scope(Target(value="admin.example.com"))[0] is False      # deny wins
    assert s.is_in_scope(Target(value="evil.com"))[0] is False               # default deny


def test_cidr_scope():
    s = ScopePolicy.from_lists(allow=["203.0.113.0/24"])
    assert s.is_in_scope(Target(value="203.0.113.7"))[0] is True
    assert s.is_in_scope(Target(value="203.0.114.7"))[0] is False


def test_preauthorized_action_allowed(tmp_path):
    g = _guard(tmp_path)
    d = g.authorize(_action("app.example.com", RiskTier.ACTIVE))
    assert d.allowed is True


def test_out_of_scope_denied(tmp_path):
    g = _guard(tmp_path)
    d = g.authorize(_action("evil.com", RiskTier.PASSIVE))
    assert d.allowed is False and d.stage == "scope"


def test_exploit_requires_approval_fails_closed(tmp_path):
    g = _guard(tmp_path)
    d = g.authorize(_action("app.example.com", RiskTier.EXPLOIT))
    assert d.allowed is False and d.stage == "approval"


def test_prohibited_kind_denied(tmp_path):
    scope = ScopePolicy.from_lists(allow=["*.example.com"], prohibited_action_kinds=["dos"])
    g = SafetyGuard(scope, _engagement(), ApprovalGate(AutoDenyBackend()),
                    AuditLog(tmp_path / "a.jsonl"))
    d = g.authorize(_action("app.example.com", RiskTier.ACTIVE, kind="dos"))
    assert d.allowed is False and d.stage == "prohibition"


def test_audit_chain_intact(tmp_path):
    g = _guard(tmp_path)
    g.authorize(_action("app.example.com", RiskTier.ACTIVE))
    g.authorize(_action("evil.com", RiskTier.PASSIVE))
    ok, reason = g.audit.verify()
    assert ok is True, reason


def test_audit_tamper_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("e", {"a": 1})
    log.record("e", {"a": 2})
    lines = path.read_text().splitlines()
    lines[0] = lines[0].replace('"a":1', '"a":999')
    path.write_text("\n".join(lines) + "\n")
    ok, _ = AuditLog(path).verify()
    assert ok is False
