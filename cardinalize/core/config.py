"""Engagement configuration: the single file that authorizes and bounds a run.

An engagement defines WHO authorized WHAT scope, for HOW LONG, which engines/LLMs to
use, and how strict verification is. Scope may be given directly or imported from a
bug-bounty program; either way it resolves to one enforced ScopePolicy.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from cardinalize.bugbounty.program import BountyProgram
from cardinalize.llm.provider import RoleModelMap
from cardinalize.models import RiskTier, Target
from cardinalize.safety.authorization import EngagementAuthorization
from cardinalize.safety.scope import ScopePolicy
from cardinalize.verification.verifier import VerifyConfig


class EngagementBlock(BaseModel):
    engagement_id: str
    client: str
    authorized_by: str
    authorization_ref: str
    valid_from: datetime
    valid_until: datetime
    preauthorized_risk: list[RiskTier] = Field(default_factory=lambda: [RiskTier.PASSIVE])
    contact: str | None = None


class EngagementConfig(BaseModel):
    engagement: EngagementBlock
    scope: ScopePolicy | None = None
    bugbounty: BountyProgram | None = None
    llm: RoleModelMap = Field(default_factory=RoleModelMap)
    verification: VerifyConfig = Field(default_factory=VerifyConfig)
    enabled_engines: list[str] = Field(default_factory=list)
    targets: list[str] = Field(default_factory=list)
    run_dir: str = "runs/default"

    # -- resolved views ---------------------------------------------------- #
    def resolved_scope(self) -> ScopePolicy:
        if self.bugbounty is not None:
            return self.bugbounty.to_scope_policy()
        if self.scope is not None:
            return self.scope
        raise ValueError("engagement defines neither `scope` nor `bugbounty`")

    def authorization(self) -> EngagementAuthorization:
        e = self.engagement
        return EngagementAuthorization(
            engagement_id=e.engagement_id,
            client=e.client,
            authorized_by=e.authorized_by,
            authorization_ref=e.authorization_ref,
            scope_name=self.resolved_scope().name,
            valid_from=e.valid_from,
            valid_until=e.valid_until,
            preauthorized_risk=e.preauthorized_risk,
            contact=e.contact,
        )

    def target_objects(self) -> list[Target]:
        return [Target(value=t) for t in self.targets]

    @property
    def audit_path(self) -> str:
        return str(Path(self.run_dir) / "audit.jsonl")

    @property
    def evidence_path(self) -> str:
        return str(Path(self.run_dir) / "evidence.jsonl")


def load_engagement(path: str | Path) -> EngagementConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return EngagementConfig.model_validate(data)
