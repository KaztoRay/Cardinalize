"""CyberStrike adapter (AGPL-3.0-only) — drives a headless CyberStrike server.

Integration model B (supervised): CyberStrike is a capable autonomous agent with its
own loop, so Cardinalize does NOT gate its individual sub-actions. Instead it:
  1. only ever points CyberStrike at a target the safety guard already admitted
     (in-scope, authorized) — scope enforced at the input boundary;
  2. captures CyberStrike's reported vulnerabilities as UNVERIFIED hypotheses and
     re-runs each through Cardinalize's verifier before it can be reported —
     anti-hallucination enforced at the output boundary.

The HTTP bridge (cyberstrike_server) was confirmed live: server start, /global/health,
/agent, /session create all work on this host. Running the agent (prompt) additionally
needs a configured LLM provider; without one the adapter degrades (EngineNotWired).
"""

from __future__ import annotations

from typing import Any

from cardinalize.engines._detect import binary_on_path, engine_dir_present
from cardinalize.engines.base import (
    EngineAdapter,
    EngineCapability,
    EngineNotWired,
    EngineResult,
)
from cardinalize.models import Action, Evidence, EvidenceKind, Finding, Phase, Severity, Target


class CyberStrikeAdapter(EngineAdapter):
    name = "cyberstrike"
    source_license = "AGPL-3.0-only"
    source_url = "https://github.com/CyberStrikeus/CyberStrike"

    def __init__(
        self,
        server: Any | None = None,
        provider_id: str | None = None,
        model_id: str | None = None,
        agent: str = "cyberstrike",
    ) -> None:
        self._server = server          # injectable CyberStrikeServer (or stub for tests)
        self._provider_id = provider_id
        self._model_id = model_id
        self._agent = agent

    def available(self) -> bool:
        return binary_on_path("cyberstrike") or engine_dir_present("CyberStrike")

    def capabilities(self) -> list[EngineCapability]:
        return [
            EngineCapability(phase=Phase.RECON, action_kinds=["wstg_recon"]),
            EngineCapability(phase=Phase.VULN_HYPOTHESIS, action_kinds=["wstg", "scan"]),
            EngineCapability(phase=Phase.EXPLOIT, action_kinds=["wstg_exploit"]),
        ]

    def _get_server(self) -> Any:
        if self._server is not None:
            return self._server
        # Lazy import so the package (and `cardinalize engines`) works without httpx.
        from cardinalize.engines.cyberstrike_server import CyberStrikeServer

        server = CyberStrikeServer()
        if not server.is_healthy():
            server.start()
        self._server = server
        return server

    def execute(self, action: Action) -> EngineResult:
        server = self._get_server()
        if not server.has_provider():
            raise EngineNotWired(
                "CyberStrike server has no LLM provider configured. Add a provider/API key "
                "(see `/config/providers`) before running the agent."
            )
        if not (self._provider_id and self._model_id):
            raise EngineNotWired(
                "CyberStrike adapter needs provider_id and model_id to prompt the agent."
            )

        session_id = server.create_session()
        instruction = (
            action.params.get("instruction")
            or f"Authorized security test of {action.target.value}. "
            "Find and prove vulnerabilities with evidence; do not go out of scope."
        )
        response = server.prompt(
            session_id, instruction, self._provider_id, self._model_id, agent=self._agent
        )
        messages = server.messages(session_id)

        evidence = [
            Evidence(
                kind=EvidenceKind.COMMAND_OUTPUT,
                summary=f"CyberStrike session {session_id} agent response",
                data={"response": response, "messages": messages},
                source_action_id=action.id,
            )
        ]
        hypotheses = self._extract_hypotheses(messages, action.target)
        return EngineResult(
            ok=True,
            action_id=action.id,
            evidence=evidence,
            hypotheses=hypotheses,
            detail=f"cyberstrike agent run (session {session_id}); "
            f"{len(hypotheses)} hypotheses for verification",
        )

    def _extract_hypotheses(self, messages: list[dict], target: Target) -> list[Finding]:
        """Best-effort extraction of vulnerability records from the agent's messages.

        CyberStrike logs vulnerabilities via its intel/vulnerability tools; they surface
        as tool-result parts. Shapes are finalized from a live run — until then we pull
        parts that self-identify as vulnerabilities. Every result is UNVERIFIED and must
        pass Cardinalize's verifier before it is reportable (no finding is trusted here).
        """
        found: list[Finding] = []
        for msg in messages:
            for part in msg.get("parts", []) or []:
                vuln = self._part_as_vuln(part)
                if vuln is None:
                    continue
                found.append(
                    Finding(
                        title=vuln.get("title") or vuln.get("name") or "CyberStrike finding",
                        vuln_class=vuln.get("class") or vuln.get("type") or "unknown",
                        cwe=vuln.get("cwe"),
                        severity=self._severity(vuln.get("severity")),
                        target=target,
                        hypothesis=str(vuln.get("description") or vuln),
                        cvss_vector=vuln.get("cvss"),
                    )
                )
        return found

    @staticmethod
    def _part_as_vuln(part: dict) -> dict | None:
        if not isinstance(part, dict):
            return None
        # tool parts carry structured tool output; vulnerability tools name themselves.
        tool = str(part.get("tool") or part.get("name") or "").lower()
        if "vuln" in tool or "intel" in tool:
            state = part.get("state") or {}
            out = state.get("output") if isinstance(state, dict) else None
            if isinstance(out, dict):
                return out
        if part.get("type") == "vulnerability" and isinstance(part.get("data"), dict):
            return part["data"]
        return None

    @staticmethod
    def _severity(value: Any) -> Severity:
        try:
            return Severity(str(value).lower())
        except ValueError:
            return Severity.INFO


def register_builtin_adapters() -> None:
    """Register all five built-in engine adapters with the global registry."""
    from cardinalize.engines.artex_adapter import ArtexAdapter
    from cardinalize.engines.base import registry
    from cardinalize.engines.pentagi_adapter import PentagiAdapter
    from cardinalize.engines.pentestgpt_adapter import PentestGPTAdapter
    from cardinalize.engines.strix_adapter import StrixAdapter

    for adapter in (
        StrixAdapter(),
        PentestGPTAdapter(),
        PentagiAdapter(),
        ArtexAdapter(),
        CyberStrikeAdapter(),
    ):
        registry.register(adapter)
