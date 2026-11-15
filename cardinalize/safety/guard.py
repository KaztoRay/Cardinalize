"""SafetyGuard — the single choke point every offensive action must pass through.

Order of checks (fail closed at the first failure):
    1. program prohibitions (prohibited technique / risk tier)
    2. scope          (target provably in scope)
    3. authorization  (engagement signed and in-window)
    4. approval       (human-in-the-loop for high-risk tiers)
Every outcome is written to the audit log.
"""

from __future__ import annotations

from pydantic import BaseModel

from cardinalize.models import Action
from cardinalize.safety.approval import ApprovalGate
from cardinalize.safety.audit import AuditLog
from cardinalize.safety.authorization import EngagementAuthorization
from cardinalize.safety.scope import ScopePolicy


class Decision(BaseModel):
    allowed: bool
    stage: str          # which stage decided (prohibition|scope|authorization|approval)
    reason: str
    action_id: str
    approver: str | None = None

    def raise_if_denied(self) -> None:
        if not self.allowed:
            raise PermissionError(f"[{self.stage}] action {self.action_id} denied: {self.reason}")


class SafetyGuard:
    def __init__(
        self,
        scope: ScopePolicy,
        engagement: EngagementAuthorization,
        approval: ApprovalGate,
        audit: AuditLog,
    ) -> None:
        self.scope = scope
        self.engagement = engagement
        self.approval = approval
        self.audit = audit

    def authorize(self, action: Action) -> Decision:
        decision = self._evaluate(action)
        self.audit.record(
            "action.decision",
            {
                "action": action.model_dump(mode="json"),
                "allowed": decision.allowed,
                "stage": decision.stage,
                "reason": decision.reason,
                "approver": decision.approver,
            },
        )
        return decision

    def _evaluate(self, action: Action) -> Decision:
        # 1. program-level prohibitions (bug-bounty / engagement bans)
        ok, reason = self.scope.action_allowed(action.kind, action.risk.value)
        if not ok:
            return Decision(allowed=False, stage="prohibition", reason=reason, action_id=action.id)

        # 2. scope
        ok, reason = self.scope.is_in_scope(action.target)
        if not ok:
            return Decision(allowed=False, stage="scope", reason=reason, action_id=action.id)

        # 3. engagement authorization window
        ok, reason = self.engagement.is_active()
        if not ok:
            return Decision(allowed=False, stage="authorization", reason=reason, action_id=action.id)

        # 4. human-in-the-loop approval
        approval = self.approval.evaluate(action, self.engagement)
        if not approval.approved:
            return Decision(
                allowed=False,
                stage="approval",
                reason=approval.reason,
                action_id=action.id,
                approver=approval.approver,
            )

        return Decision(
            allowed=True,
            stage="approval",
            reason=approval.reason,
            action_id=action.id,
            approver=approval.approver,
        )
