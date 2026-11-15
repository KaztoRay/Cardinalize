"""Human-in-the-loop approval gate.

Actions whose risk tier exceeds what the engagement pre-authorizes must be approved
by a human before they run. The gate itself is transport-agnostic: an
:class:`ApprovalBackend` decides how the human is asked (CLI prompt, web UI, chat,
ticket). The default backend DENIES — fail closed, never fail open.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone

from pydantic import BaseModel, Field

from cardinalize.models import Action, RiskTier
from cardinalize.safety.authorization import EngagementAuthorization


class ApprovalDecision(BaseModel):
    approved: bool
    approver: str
    reason: str = ""
    at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalBackend(ABC):
    """How a human is asked to approve an action."""

    @abstractmethod
    def request(self, action: Action, context: str) -> ApprovalDecision: ...


class AutoDenyBackend(ApprovalBackend):
    """Fail-closed default: if no real approval channel is wired, deny."""

    def request(self, action: Action, context: str) -> ApprovalDecision:
        return ApprovalDecision(
            approved=False,
            approver="auto-deny",
            reason="no interactive approval backend configured; failing closed",
        )


class CallbackBackend(ApprovalBackend):
    """Wrap any callable `(action, context) -> bool` as an approval backend.

    Useful for a CLI prompt, a test harness, or a web approval hook.
    """

    def __init__(self, fn, approver: str = "callback") -> None:
        self._fn = fn
        self._approver = approver

    def request(self, action: Action, context: str) -> ApprovalDecision:
        ok = bool(self._fn(action, context))
        return ApprovalDecision(
            approved=ok,
            approver=self._approver,
            reason="approved via callback" if ok else "denied via callback",
        )


class ApprovalGate:
    def __init__(self, backend: ApprovalBackend | None = None) -> None:
        self.backend = backend or AutoDenyBackend()

    def evaluate(
        self,
        action: Action,
        engagement: EngagementAuthorization,
    ) -> ApprovalDecision:
        """Approve automatically when pre-authorized, otherwise ask the human."""
        if engagement.preauthorizes(action.risk):
            return ApprovalDecision(
                approved=True,
                approver="engagement-preauthorization",
                reason=f"risk '{action.risk.value}' pre-authorized by engagement {engagement.engagement_id}",
            )
        context = (
            f"engagement={engagement.engagement_id} client={engagement.client} "
            f"risk={action.risk.value} kind={action.kind} target={action.target.value}"
        )
        return self.backend.request(action, context)
