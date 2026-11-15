"""Engagement authorization record.

Represents the "explicit written authorization" that legitimizes an engagement.
It does not *create* authorization — a human does that off-system (signed SoW, bug
bounty program enrollment) — it records and enforces it: who authorized what, for
which scope, during which window, with a reference to the signed artifact.
"""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from cardinalize.models import RiskTier


class EngagementAuthorization(BaseModel):
    engagement_id: str
    client: str                      # org/person who owns the targets
    authorized_by: str               # who granted permission (name/role)
    authorization_ref: str           # pointer to the signed artifact (contract id, BB program URL, file hash)
    scope_name: str                  # the ScopePolicy this authorization binds to
    valid_from: datetime
    valid_until: datetime
    # risk tiers the engagement pre-authorizes to run without per-action human approval.
    # Anything above these still requires an explicit approval.
    preauthorized_risk: list[RiskTier] = Field(default_factory=lambda: [RiskTier.PASSIVE])
    contact: str | None = None
    notes: str | None = None

    def is_active(self, at: datetime | None = None) -> tuple[bool, str]:
        now = at or datetime.now(timezone.utc)
        if now < self.valid_from:
            return False, f"engagement authorization not yet valid (starts {self.valid_from.isoformat()})"
        if now > self.valid_until:
            return False, f"engagement authorization expired ({self.valid_until.isoformat()})"
        if not self.authorization_ref.strip():
            return False, "engagement has no authorization reference (unsigned)"
        return True, "engagement authorization active"

    def preauthorizes(self, risk: RiskTier) -> bool:
        return any(risk.level <= t.level for t in self.preauthorized_risk)
