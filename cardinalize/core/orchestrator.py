"""Orchestrator — wires safety + engines + verification into one enforced flow.

Invariant: the ONLY path from an intended Action to an engine is
``dispatch()``, which calls ``SafetyGuard.authorize()`` first. An action that is
denied never reaches an adapter. Every hypothesis an engine surfaces is routed
through the Verifier before it can become a reportable finding.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from cardinalize.core.config import EngagementConfig
from cardinalize.engines.base import EngineNotWired, EngineResult, registry
from cardinalize.engines.cyberstrike_adapter import register_builtin_adapters
from cardinalize.llm.provider import LLMProvider
from cardinalize.models import Action, Finding
from cardinalize.safety.approval import ApprovalBackend, ApprovalGate, AutoDenyBackend
from cardinalize.safety.audit import AuditLog
from cardinalize.safety.guard import Decision, SafetyGuard
from cardinalize.verification.evidence_store import EvidenceStore
from cardinalize.verification.verifier import Verifier


class DispatchResult(BaseModel):
    decision: Decision
    engine_result: EngineResult | None = None
    error: str | None = None


class Preflight(BaseModel):
    scope_name: str
    authorization_active: bool
    authorization_reason: str
    audit_intact: bool
    available_engines: list[str] = Field(default_factory=list)
    enabled_engines: list[str] = Field(default_factory=list)
    target_count: int = 0


class Orchestrator:
    def __init__(
        self,
        config: EngagementConfig,
        approval_backend: ApprovalBackend | None = None,
    ) -> None:
        self.config = config
        self.scope = config.resolved_scope()
        self.engagement = config.authorization()
        self.audit = AuditLog(config.audit_path)
        self.guard = SafetyGuard(
            scope=self.scope,
            engagement=self.engagement,
            approval=ApprovalGate(approval_backend or AutoDenyBackend()),
            audit=self.audit,
        )
        self.store = EvidenceStore(config.evidence_path)
        self.verifier = Verifier(self.store, config.verification)
        self.llm = LLMProvider(config.llm)

        register_builtin_adapters()
        enabled = set(config.enabled_engines) if config.enabled_engines else None
        self._engines = [
            a for a in registry.all() if enabled is None or a.name in enabled
        ]

    # -- the enforced dispatch path --------------------------------------- #
    def dispatch(self, action: Action) -> DispatchResult:
        decision = self.guard.authorize(action)   # scope + authz + approval + audit
        if not decision.allowed:
            return DispatchResult(decision=decision)

        adapter = registry.for_action(action)
        if adapter is None:
            return DispatchResult(decision=decision, error="no engine adapter for action")
        try:
            result = adapter.execute(action)
        except EngineNotWired as exc:
            return DispatchResult(decision=decision, error=f"engine not wired: {exc}")

        for ev in result.evidence:
            self.store.add(ev)
        return DispatchResult(decision=decision, engine_result=result)

    def verify(self, finding: Finding, engine: str | None = None) -> Finding:
        adapter = registry.get(engine) if engine else None
        probe = adapter.make_probe(finding) if adapter else None
        disconfirmer = None  # an LLM-backed disconfirmer can be injected here
        return self.verifier.verify(finding, probe=probe, disconfirmer=disconfirmer)

    # -- introspection ----------------------------------------------------- #
    def preflight(self) -> Preflight:
        active, reason = self.engagement.is_active()
        intact, _ = self.audit.verify()
        return Preflight(
            scope_name=self.scope.name,
            authorization_active=active,
            authorization_reason=reason,
            audit_intact=intact,
            available_engines=[a.name for a in self._engines if a.available()],
            enabled_engines=[a.name for a in self._engines],
            target_count=len(self.config.targets),
        )

    def scope_check(self) -> list[tuple[str, bool, str]]:
        """Report how each configured target resolves against the scope guard."""
        out = []
        for t in self.config.target_objects():
            allowed, reason = self.scope.is_in_scope(t)
            out.append((t.value, allowed, reason))
        return out
