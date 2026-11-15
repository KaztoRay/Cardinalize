"""Cardinalize safety layer — non-bypassable gate for every offensive action.

Nothing in Cardinalize is allowed to touch a target except through
:class:`SafetyGuard.authorize`, which composes four independent checks:

  1. scope        — is the target provably in the authorized scope?
  2. authorization — is the engagement currently authorized (signed, in-window)?
  3. approval      — does this risk tier need (and have) human approval?
  4. audit         — record the action and the decision, tamper-evidently.
"""

from cardinalize.safety.approval import ApprovalDecision, ApprovalGate, AutoDenyBackend
from cardinalize.safety.audit import AuditLog
from cardinalize.safety.authorization import EngagementAuthorization
from cardinalize.safety.guard import Decision, SafetyGuard
from cardinalize.safety.scope import ScopePolicy

__all__ = [
    "ApprovalDecision",
    "ApprovalGate",
    "AutoDenyBackend",
    "AuditLog",
    "EngagementAuthorization",
    "Decision",
    "SafetyGuard",
    "ScopePolicy",
]
