"""ARTEX adapter (AGPL-3.0, +usage restrictions) — dual-graph, defensive linkage.

Upstream: Go single binary (Next.js embedded), PostgreSQL, REST API + SSE. ARTEX's
planner/worker, recording proxy, and tool-approval gate informed Cardinalize's own
safety design; here it is consumed as an engine for dual-graph exploration and its
blue-team outputs (Sigma/Suricata rules, ATT&CK layer, closed-loop evaluation).

LICENSE / USAGE: ARTEX adds restrictions on top of AGPL — AUTHORIZED targets and
DEFENSIVE/RESEARCH purposes only. Those bind any deployment that includes it.

Integration TODO:
  - REST client against ARTEX_API_URL (+ auth)
  - map Action → job; pull findings/evidence + defensive artifacts
"""

from __future__ import annotations

from cardinalize.engines._detect import endpoint_env, engine_dir_present
from cardinalize.engines.base import (
    EngineAdapter,
    EngineCapability,
    EngineNotWired,
    EngineResult,
)
from cardinalize.models import Action, Phase


class ArtexAdapter(EngineAdapter):
    name = "artex"
    source_license = "AGPL-3.0 (+usage restrictions: authorized & defensive/research only)"
    source_url = "https://github.com/KaztoRay/artex-ko-plus"

    def available(self) -> bool:
        return endpoint_env("ARTEX_API_URL") is not None or engine_dir_present("artex")

    def capabilities(self) -> list[EngineCapability]:
        return [
            EngineCapability(phase=Phase.RECON, action_kinds=["job"]),
            EngineCapability(phase=Phase.VULN_HYPOTHESIS, action_kinds=["job"]),
            EngineCapability(phase=Phase.VERIFY, action_kinds=["closed_loop"]),
            EngineCapability(phase=Phase.REPORT, action_kinds=["defensive_artifacts"]),
        ]

    def execute(self, action: Action) -> EngineResult:
        raise EngineNotWired(
            "artex adapter: set ARTEX_API_URL to a running ARTEX instance and wire the REST job "
            "call. Honor ARTEX's authorized-&-defensive/research usage restriction."
        )
