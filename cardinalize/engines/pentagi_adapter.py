"""Pentagi adapter (MIT) — multi-agent orchestration + Langfuse observability.

Integration model B (supervised): Pentagi is a fully autonomous multi-agent system
with its own execution loop, so Cardinalize points it only at a guard-admitted target
(scope at the input boundary) and re-verifies everything it reports (anti-hallucination
at the output boundary).

Grounded in vxcontrol/pentagi (see ``pentagi_client`` for the exact GraphQL contract).
Pentagi emits a narrative task tree (``Task.result`` / ``Subtask.result`` free text),
not structured vulnerability records, so each completed task's result is surfaced as a
single UNVERIFIED hypothesis carrying the narrative as its claim; Cardinalize's verifier
must reproduce it against the target before it can become a finding.

Pentagi's Langfuse stack can also back Cardinalize's own tracing (deployed via
``engines/pentagi/docker-compose-langfuse.yml``).
"""

from __future__ import annotations

import os
import time
from typing import Any

from cardinalize.engines._detect import endpoint_env, engine_dir_present
from cardinalize.engines.base import (
    EngineAdapter,
    EngineCapability,
    EngineNotWired,
    EngineResult,
)
from cardinalize.models import (
    Action,
    Evidence,
    EvidenceKind,
    Finding,
    Phase,
    Severity,
    Target,
)


class PentagiAdapter(EngineAdapter):
    name = "pentagi"
    source_license = "MIT"
    source_url = "https://github.com/vxcontrol/pentagi"

    def __init__(
        self,
        client: Any | None = None,
        *,
        model_provider: str | None = None,
        poll_interval: float = 10.0,
        max_wait: float = 1800.0,
    ) -> None:
        self._client = client  # injectable PentagiClient (or stub in tests)
        self._model_provider = model_provider or os.environ.get("PENTAGI_PROVIDER") or "anthropic"
        self._poll_interval = poll_interval
        self._max_wait = max_wait

    def available(self) -> bool:
        return (
            endpoint_env("PENTAGI_URL") is not None
            or endpoint_env("PENTAGI_GRAPHQL_URL") is not None
            or engine_dir_present("pentagi")
        )

    def capabilities(self) -> list[EngineCapability]:
        return [
            EngineCapability(phase=Phase.RECON, action_kinds=["flow"]),
            EngineCapability(phase=Phase.ATTACK_PATH, action_kinds=["flow"]),
            EngineCapability(phase=Phase.EXPLOIT, action_kinds=["flow"]),
        ]

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        from cardinalize.engines.pentagi_client import PentagiClient

        self._client = PentagiClient()
        return self._client

    def execute(self, action: Action) -> EngineResult:
        client = self._get_client()
        if not getattr(client, "is_reachable", lambda: True)():
            raise EngineNotWired(
                "pentagi adapter: no running Pentagi stack reachable. Set PENTAGI_URL to a "
                "running backend (default https://127.0.0.1:8443) with credentials."
            )

        instruction = action.params.get("instruction") or (
            f"Authorized security assessment of {action.target.value}. Enumerate, find and "
            "prove vulnerabilities with concrete evidence. Stay strictly in scope."
        )
        provider = action.params.get("model_provider") or self._model_provider

        flow = client.create_flow(provider, instruction)
        flow_id = str(flow.get("id"))
        tasks = self._wait_for_flow(client, flow_id)

        evidence: list[Evidence] = [
            Evidence(
                kind=EvidenceKind.COMMAND_OUTPUT,
                summary=f"pentagi flow {flow_id} task tree",
                data={"flow": flow, "tasks": tasks},
                source_action_id=action.id,
            )
        ]
        hypotheses = self._to_hypotheses(tasks, action.target, action.id, evidence)
        return EngineResult(
            ok=True,
            action_id=action.id,
            evidence=evidence,
            hypotheses=hypotheses,
            detail=(
                f"pentagi flow {flow_id} ({len(tasks)} tasks); {len(hypotheses)} UNVERIFIED "
                "hypotheses queued for Cardinalize verification"
            ),
        )

    def _wait_for_flow(self, client: Any, flow_id: str) -> list[dict[str, Any]]:
        from cardinalize.engines.pentagi_client import TERMINAL_STATUSES

        deadline = time.monotonic() + self._max_wait
        tasks: list[dict[str, Any]] = []
        while True:
            flow = client.get_flow(flow_id)
            tasks = client.get_tasks(flow_id)
            status = str(flow.get("status") or "").lower()
            if status in TERMINAL_STATUSES or time.monotonic() >= deadline:
                break
            time.sleep(self._poll_interval)
        return tasks

    def _to_hypotheses(
        self,
        tasks: list[dict[str, Any]],
        target: Target,
        action_id: str,
        evidence: list[Evidence],
    ) -> list[Finding]:
        found: list[Finding] = []
        for task in tasks:
            if not isinstance(task, dict):
                continue
            result_text = (task.get("result") or "").strip()
            if not result_text:
                continue
            ev = Evidence(
                kind=EvidenceKind.NOTE,
                summary=f"pentagi task result: {task.get('title') or task.get('id')}",
                data={
                    "task_id": task.get("id"),
                    "result": result_text,
                    "subtasks": task.get("subtasks") or [],
                },
                source_action_id=action_id,
            )
            evidence.append(ev)
            found.append(
                Finding(
                    title=str(task.get("title") or "pentagi finding"),
                    vuln_class="unknown",
                    severity=Severity.INFO,
                    target=target,
                    hypothesis=result_text,
                    evidence_ids=[ev.id],
                )
            )
        return found
