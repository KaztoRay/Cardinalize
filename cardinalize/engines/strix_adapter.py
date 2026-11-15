"""strix adapter (Apache-2.0) — Dockerized agent sandbox, exploit PoC validation.

Upstream invocation: the `strix` / `strix-agent` CLI runs agents inside a Docker
sandbox and writes results to ``strix_runs/<run>``. This adapter shells out to that
CLI for an authorized action and parses the run output into evidence + hypotheses.

Integration TODO (wire in scripts/setup-engines fetch of usestrix/strix):
  - map Action{kind,target,params} → strix CLI args / target spec
  - parse strix_runs/<run> artifacts → Evidence (http_exchange, poc_result)
  - implement make_probe() using strix's PoC runner for deterministic re-tests
"""

from __future__ import annotations

from cardinalize.engines._detect import binary_on_path, engine_dir_present
from cardinalize.engines.base import (
    EngineAdapter,
    EngineCapability,
    EngineNotWired,
    EngineResult,
)
from cardinalize.models import Action, Phase


class StrixAdapter(EngineAdapter):
    name = "strix"
    source_license = "Apache-2.0"
    source_url = "https://github.com/usestrix/strix"

    def available(self) -> bool:
        return binary_on_path("strix") or engine_dir_present("strix")

    def capabilities(self) -> list[EngineCapability]:
        return [
            EngineCapability(phase=Phase.RECON, action_kinds=["crawl", "fingerprint"]),
            EngineCapability(phase=Phase.EXPLOIT, action_kinds=["poc", "xss", "sqli", "ssrf", "idor"]),
            EngineCapability(phase=Phase.VERIFY, action_kinds=["poc_rerun"]),
        ]

    def execute(self, action: Action) -> EngineResult:
        raise EngineNotWired(
            "strix adapter: install usestrix/strix (Docker) and wire the CLI call. "
            "Action was pre-authorized by the safety guard; only the engine binding is missing."
        )
