"""Engine adapter contract + a small registry.

Contract an adapter fulfills:
  - available()      : is the engine actually installed/reachable right now?
  - capabilities()   : which phases / action kinds it can perform
  - execute(action)  : run ONE already-authorized action, return evidence
  - make_probe(...)  : (optional) build a deterministic verification probe

`execute` receives only actions the SafetyGuard has already approved.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from pydantic import BaseModel, Field

from cardinalize.models import Action, Evidence, Finding, Phase
from cardinalize.verification.verifier import VerificationProbe


class EngineNotWired(NotImplementedError):
    """Raised when an adapter's upstream engine integration is not yet connected."""


class EngineCapability(BaseModel):
    phase: Phase
    action_kinds: list[str] = Field(default_factory=list)


class EngineResult(BaseModel):
    ok: bool
    action_id: str
    evidence: list[Evidence] = Field(default_factory=list)
    # LLM-proposed hypotheses this run surfaced. They are NOT findings until verified.
    hypotheses: list[Finding] = Field(default_factory=list)
    detail: str = ""


class EngineAdapter(ABC):
    name: str = "base"
    source_license: str = "unknown"
    source_url: str = ""

    @abstractmethod
    def available(self) -> bool: ...

    @abstractmethod
    def capabilities(self) -> list[EngineCapability]: ...

    @abstractmethod
    def execute(self, action: Action) -> EngineResult: ...

    def make_probe(self, finding: Finding) -> VerificationProbe | None:
        """Return a deterministic probe that re-tests `finding`, if this engine can."""
        return None

    def supports(self, phase: Phase, kind: str) -> bool:
        return any(
            cap.phase is phase and (not cap.action_kinds or kind in cap.action_kinds)
            for cap in self.capabilities()
        )


class _Registry:
    def __init__(self) -> None:
        self._adapters: dict[str, EngineAdapter] = {}

    def register(self, adapter: EngineAdapter) -> None:
        self._adapters[adapter.name] = adapter

    def get(self, name: str) -> EngineAdapter | None:
        return self._adapters.get(name)

    def all(self) -> list[EngineAdapter]:
        return list(self._adapters.values())

    def available(self) -> list[EngineAdapter]:
        return [a for a in self._adapters.values() if a.available()]

    def for_action(self, action: Action) -> EngineAdapter | None:
        # explicit engine wins; otherwise first available adapter that supports it
        if action.engine and (a := self._adapters.get(action.engine)) is not None:
            return a
        for a in self._adapters.values():
            if a.available() and a.supports(action.phase, action.kind):
                return a
        return None


registry = _Registry()
