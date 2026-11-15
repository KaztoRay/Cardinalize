"""ARTEX adapter (AGPL-3.0, +usage restrictions) — dual-graph, defensive linkage.

ARTEX is the engine closest to Cardinalize's own design (planner/worker, recording
proxy, built-in scope guard + tool-approval gate, defensive linkage), and in this
project it is also the GUI/shell. Here it is consumed as an engine for dual-graph
exploration and its blue-team outputs (Sigma/Suricata rules, ATT&CK layer, closed-loop
evaluation).

Integration: Cardinalize creates a task, pins the admitted target into ARTEX's own
scope (defence in depth: ARTEX enforces scope too), starts the planner, then pulls the
exploration-graph findings. Although ARTEX grades its own findings, Cardinalize does
NOT trust that grade — every finding is imported as an UNVERIFIED hypothesis and must
pass Cardinalize's verifier. ARTEX's defensive artifacts are captured as evidence.

Grounded in KaztoRay/artex-ko-plus (see ``artex_client`` for the exact REST contract).

LICENSE / USAGE: ARTEX adds restrictions on top of AGPL — AUTHORIZED targets and
DEFENSIVE/RESEARCH purposes only. Those bind any deployment that includes it.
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

# ARTEX finding statuses that mean "nothing actionable" — skipped on import.
_ARTEX_DISCARDED = frozenset({"false_positive", "ignored", "duplicate"})


class ArtexAdapter(EngineAdapter):
    name = "artex"
    source_license = "AGPL-3.0 (+usage restrictions: authorized & defensive/research only)"
    source_url = "https://github.com/KaztoRay/artex-ko-plus"

    def __init__(
        self,
        client: Any | None = None,
        *,
        poll_interval: float = 10.0,
        max_wait: float = 1800.0,
    ) -> None:
        self._client = client  # injectable ArtexClient (or stub in tests)
        self._poll_interval = poll_interval
        self._max_wait = max_wait

    def available(self) -> bool:
        return endpoint_env("ARTEX_API_URL") is not None or engine_dir_present("artex")

    def capabilities(self) -> list[EngineCapability]:
        return [
            EngineCapability(phase=Phase.RECON, action_kinds=["job", "task"]),
            EngineCapability(phase=Phase.VULN_HYPOTHESIS, action_kinds=["job", "task"]),
            EngineCapability(phase=Phase.VERIFY, action_kinds=["closed_loop"]),
            EngineCapability(phase=Phase.REPORT, action_kinds=["defensive_artifacts"]),
        ]

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        from cardinalize.engines.artex_client import ArtexClient

        self._client = ArtexClient()
        return self._client

    def execute(self, action: Action) -> EngineResult:
        client = self._get_client()
        if not getattr(client, "is_reachable", lambda: True)():
            raise EngineNotWired(
                "artex adapter: no running ARTEX instance reachable. Set ARTEX_API_URL "
                "(default http://127.0.0.1:8787) and a credential (ARTEX_TOKEN or "
                "ARTEX_PASSWORD)."
            )

        target = action.target.value
        goal = action.params.get("goal") or (
            f"Authorized assessment of {target}: find and prove vulnerabilities with "
            "evidence. Stay in scope."
        )
        description = action.params.get("description") or f"Cardinalize task: {target}"

        task = client.create_task(description=description, goal=goal, name=f"cardinalize:{target}")
        task_id = str(task.get("id"))

        # Defence in depth: pin the admitted target into ARTEX's own scope guard too.
        try:
            client.add_scope(task_id, host=target, kind="allow")
        except Exception:  # scope add is best-effort; Cardinalize already gated the target
            pass

        client.control(task_id, action="start")
        findings_raw = self._wait_for_findings(client, task_id)

        evidence: list[Evidence] = [
            Evidence(
                kind=EvidenceKind.COMMAND_OUTPUT,
                summary=f"ARTEX task {task_id} ({target})",
                data={"task": task, "findings_count": len(findings_raw)},
                source_action_id=action.id,
            )
        ]
        hypotheses = self._to_hypotheses(client, findings_raw, action.target, action.id, evidence)
        return EngineResult(
            ok=True,
            action_id=action.id,
            evidence=evidence,
            hypotheses=hypotheses,
            detail=(
                f"ARTEX task {task_id}; {len(hypotheses)} UNVERIFIED hypotheses "
                "(ARTEX self-grading ignored) queued for Cardinalize verification"
            ),
        )

    def _wait_for_findings(self, client: Any, task_id: str) -> list[dict[str, Any]]:
        deadline = time.monotonic() + self._max_wait
        findings: list[dict[str, Any]] = []
        while True:
            task = client.get_task(task_id)
            findings = client.list_findings(task_id=task_id)
            status = str(task.get("status") or "").lower()
            if status in {"done", "failed"} or time.monotonic() >= deadline:
                break
            time.sleep(self._poll_interval)
        return findings

    def _to_hypotheses(
        self,
        client: Any,
        findings: list[dict[str, Any]],
        target: Target,
        action_id: str,
        evidence: list[Evidence],
    ) -> list[Finding]:
        found: list[Finding] = []
        for f in findings:
            if not isinstance(f, dict):
                continue
            if str(f.get("status") or "").lower() in _ARTEX_DISCARDED:
                continue
            fid = str(f.get("id") or "")

            proof = f.get("evidence")
            evidence_ids: list[str] = []
            if proof:
                ev = Evidence(
                    kind=EvidenceKind.HTTP_EXCHANGE,
                    summary=f"ARTEX evidence for {f.get('name') or fid}",
                    data={"evidence": proof, "artex_finding_id": fid},
                    source_action_id=action_id,
                )
                evidence.append(ev)
                evidence_ids.append(ev.id)

            # blue-team linkage: capture ARTEX's defensive artifacts as evidence
            defense = self._safe_defense(client, fid)
            if defense:
                dev = Evidence(
                    kind=EvidenceKind.NOTE,
                    summary=f"ARTEX defensive artifacts for {fid}",
                    data={"defense": defense, "artex_finding_id": fid},
                    source_action_id=action_id,
                )
                evidence.append(dev)
                evidence_ids.append(dev.id)

            found.append(
                Finding(
                    title=str(f.get("name") or f.get("vulnclass") or "ARTEX finding"),
                    vuln_class=str(f.get("vulnclass") or f.get("type") or "unknown").lower(),
                    severity=self._severity(f.get("severity")),
                    target=target,
                    hypothesis=str(f.get("summary") or f.get("name") or ""),
                    evidence_ids=evidence_ids,
                )
            )
        return found

    @staticmethod
    def _safe_defense(client: Any, fid: str) -> dict[str, Any]:
        if not fid:
            return {}
        getter = getattr(client, "get_finding_defense", None)
        if getter is None:
            return {}
        try:
            return getter(fid) or {}
        except Exception:
            return {}

    @staticmethod
    def _severity(value: Any) -> Severity:
        try:
            return Severity(str(value).lower())
        except ValueError:
            return Severity.INFO


def register_builtin_adapters() -> None:
    """Register all five built-in engine adapters with the global registry.

    Re-exported from here for convenience; the canonical implementation lives in
    ``cyberstrike_adapter`` to avoid import cycles.
    """
    from cardinalize.engines.cyberstrike_adapter import (
        register_builtin_adapters as _reg,
    )

    _reg()
