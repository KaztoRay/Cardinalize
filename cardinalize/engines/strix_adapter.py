"""strix adapter (Apache-2.0) — Dockerized agent sandbox, exploit PoC validation.

Integration model B (supervised sandbox): strix owns its own agent loop inside a
Docker sandbox, so Cardinalize does NOT gate its individual sub-actions. Instead it
only ever points strix at a target the safety guard already admitted (scope enforced
at the input boundary) and re-runs every reported vulnerability through Cardinalize's
verifier before it can count (anti-hallucination at the output boundary).

Grounded in usestrix/strix v1.7.1 (see ``strix_runner`` for the exact CLI + output
contract). Every vulnerability strix writes to ``vulnerabilities.json`` becomes an
``UNVERIFIED`` hypothesis here — never a trusted finding.
"""

from __future__ import annotations

from typing import Any

from cardinalize.engines._detect import binary_on_path, endpoint_env, engine_dir_present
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


class StrixAdapter(EngineAdapter):
    name = "strix"
    source_license = "Apache-2.0"
    source_url = "https://github.com/usestrix/strix"

    def __init__(self, runner: Any | None = None) -> None:
        self._runner = runner  # injectable StrixRunner (or a stub in tests)

    def available(self) -> bool:
        return (
            binary_on_path("strix")
            or engine_dir_present("strix")
            or endpoint_env("STRIX_SSH") is not None
        )

    def capabilities(self) -> list[EngineCapability]:
        return [
            EngineCapability(phase=Phase.RECON, action_kinds=["crawl", "fingerprint", "scan"]),
            EngineCapability(
                phase=Phase.EXPLOIT, action_kinds=["poc", "xss", "sqli", "ssrf", "idor", "scan"]
            ),
            EngineCapability(phase=Phase.VERIFY, action_kinds=["poc_rerun"]),
        ]

    def _get_runner(self) -> Any:
        if self._runner is not None:
            return self._runner
        from cardinalize.engines.strix_runner import StrixRunner

        self._runner = StrixRunner()
        return self._runner

    def execute(self, action: Action) -> EngineResult:
        runner = self._get_runner()
        if not runner.available():
            raise EngineNotWired(
                "strix adapter: strix CLI not on PATH and STRIX_SSH not set. Install "
                "usestrix/strix (needs Docker) or point STRIX_SSH at a Docker host."
            )
        if not runner.has_llm():
            raise EngineNotWired(
                "strix adapter: no LLM configured. Set STRIX_LLM (model slug) and the "
                "matching provider key before running the strix sandbox."
            )

        instruction = action.params.get("instruction")
        fail_on = action.params.get("fail_on")
        result = runner.run(action.target.value, instruction=instruction, fail_on=fail_on)

        evidence: list[Evidence] = [
            Evidence(
                kind=EvidenceKind.COMMAND_OUTPUT,
                summary=f"strix run {result.run_name} against {result.target}",
                data={
                    "run_name": result.run_name,
                    "run_record": result.run_record,
                    "sarif": result.sarif,
                    "stdout_tail": result.stdout_tail,
                },
                source_action_id=action.id,
            )
        ]
        hypotheses = self._to_hypotheses(result.vulnerabilities, action.target, action.id, evidence)
        return EngineResult(
            ok=True,
            action_id=action.id,
            evidence=evidence,
            hypotheses=hypotheses,
            detail=(
                f"strix sandbox run {result.run_name}; {len(hypotheses)} UNVERIFIED "
                "hypotheses queued for Cardinalize verification"
            ),
        )

    def _to_hypotheses(
        self,
        vulns: list[dict[str, Any]],
        target: Target,
        action_id: str,
        evidence: list[Evidence],
    ) -> list[Finding]:
        found: list[Finding] = []
        for v in vulns:
            if not isinstance(v, dict):
                continue
            proof = v.get("evidence")
            if proof:
                ev = Evidence(
                    kind=EvidenceKind.POC_RESULT,
                    summary=f"strix evidence for {v.get('title') or v.get('id') or 'finding'}",
                    data={"evidence": proof, "strix_vuln_id": v.get("id")},
                    source_action_id=action_id,
                )
                evidence.append(ev)
                evidence_ids = [ev.id]
            else:
                evidence_ids = []
            found.append(
                Finding(
                    title=str(v.get("title") or "strix finding"),
                    vuln_class=self._vuln_class(v),
                    cwe=self._as_cwe(v.get("cwe")),
                    severity=self._severity(v.get("severity")),
                    target=target,
                    hypothesis=str(v.get("description") or v.get("title") or ""),
                    cvss_vector=self._cvss(v.get("cvss")),
                    evidence_ids=evidence_ids,
                )
            )
        return found

    @staticmethod
    def _vuln_class(v: dict[str, Any]) -> str:
        cwe = v.get("cwe")
        return str(v.get("class") or v.get("type") or cwe or "unknown").lower()

    @staticmethod
    def _as_cwe(value: Any) -> str | None:
        if value is None:
            return None
        s = str(value)
        if s.upper().startswith("CWE-"):
            return s.upper()
        return f"CWE-{s}" if s.isdigit() else s

    @staticmethod
    def _cvss(value: Any) -> str | None:
        if value is None:
            return None
        s = str(value)
        # strix stores a numeric CVSS score; keep the vector-ish string only if present
        return s if s.upper().startswith("CVSS:") else None

    @staticmethod
    def _severity(value: Any) -> Severity:
        try:
            return Severity(str(value).lower())
        except ValueError:
            return Severity.INFO
