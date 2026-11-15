"""A bug-bounty program expressed as enforceable policy.

The whole point: a program's published scope and rules become a
:class:`~cardinalize.safety.scope.ScopePolicy` that the safety guard enforces, so
Cardinalize physically cannot act out of scope or use a prohibited technique.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from cardinalize.safety.scope import ScopePolicy, ScopeRule


class ProgramRules(BaseModel):
    """Program constraints that map onto safety-layer prohibitions."""

    # risk tiers the program forbids entirely, e.g. ["exploit"] for test-but-don't-exploit,
    # or [] when exploitation with proof is explicitly allowed.
    prohibited_risk: list[str] = Field(default_factory=list)
    # named techniques the program bans (matched against Action.kind)
    prohibited_action_kinds: list[str] = Field(default_factory=list)
    # free-form rules kept for the operator / report (not machine-enforced)
    no_dos: bool = True
    no_social_engineering: bool = True
    no_automated_scanning: bool = False
    rate_limit_rps: float | None = None
    required_test_accounts_only: bool = False
    notes: list[str] = Field(default_factory=list)

    def derived_prohibitions(self) -> tuple[list[str], list[str]]:
        kinds = list(self.prohibited_action_kinds)
        risks = list(self.prohibited_risk)
        if self.no_dos:
            kinds += ["dos", "stress_test", "load_test", "amplification"]
        if self.no_social_engineering:
            kinds += ["phishing", "social_engineering", "vishing"]
        if self.no_automated_scanning:
            kinds += ["automated_scan", "mass_scan"]
        # de-dup, preserve order
        return list(dict.fromkeys(kinds)), list(dict.fromkeys(risks))


class BountyProgram(BaseModel):
    platform: str = "self-hosted"      # hackerone | bugcrowd | intigriti | yeswehack | self-hosted
    name: str
    handle: str | None = None
    url: str | None = None
    in_scope: list[str] = Field(default_factory=list)      # patterns: *.example.com, 203.0.113.0/24
    out_of_scope: list[str] = Field(default_factory=list)
    rules: ProgramRules = Field(default_factory=ProgramRules)

    def to_scope_policy(self) -> ScopePolicy:
        kinds, risks = self.rules.derived_prohibitions()
        return ScopePolicy(
            name=f"bugbounty:{self.platform}:{self.name}",
            allow=[ScopeRule(pattern=p) for p in self.in_scope],
            deny=[ScopeRule(pattern=p) for p in self.out_of_scope],
            prohibited_action_kinds=kinds,
            prohibited_risk=risks,
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> "BountyProgram":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return cls.model_validate(data)


# NOTE: live importers (HackerOne/Bugcrowd/Intigriti/YesWeHack APIs or policy-page
# parsing) plug in here and must return a BountyProgram. They are kept out of the
# core so that scope definition always resolves to the same enforced ScopePolicy,
# whether it came from an API, a scraped policy page, or a hand-written YAML file.
class ScopeImporter:
    """Base class for platform scope importers."""

    platform: str = "base"

    def fetch(self, handle: str) -> BountyProgram:  # pragma: no cover - interface
        raise NotImplementedError(
            f"{self.platform} importer not implemented; supply scope via YAML for now"
        )
