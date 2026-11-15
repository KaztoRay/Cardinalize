"""A minimal shared blackboard + agent node contract.

Specialized agents (recon, exploit, post-exploit, verifier) read/write a shared
Blackboard so discoveries chain across agents. Each agent proposes Actions; the
orchestrator — not the agent — authorizes and dispatches them.
"""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from typing import Any

from cardinalize.models import Action, Evidence, Finding


class Blackboard:
    """Thread-safe shared state for parallel agents."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.facts: dict[str, Any] = {}
        self.evidence: list[Evidence] = []
        self.hypotheses: list[Finding] = []

    def put_fact(self, key: str, value: Any) -> None:
        with self._lock:
            self.facts[key] = value

    def add_evidence(self, ev: Evidence) -> None:
        with self._lock:
            self.evidence.append(ev)

    def add_hypothesis(self, finding: Finding) -> None:
        with self._lock:
            self.hypotheses.append(finding)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "facts": dict(self.facts),
                "evidence": list(self.evidence),
                "hypotheses": list(self.hypotheses),
            }


class AgentNode(ABC):
    """An agent proposes actions from the current blackboard state.

    It never executes against a target itself — it returns Actions for the
    orchestrator to gate and dispatch.
    """

    role: str = "agent"

    @abstractmethod
    def propose(self, board: Blackboard) -> list[Action]: ...
