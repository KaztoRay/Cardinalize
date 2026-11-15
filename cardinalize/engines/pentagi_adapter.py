"""Pentagi adapter (MIT) — multi-agent orchestration + Langfuse observability.

Upstream: Go backend exposing a GraphQL API (React frontend). This adapter talks to
the Pentagi GraphQL endpoint (set ``PENTAGI_GRAPHQL_URL``) to run flows and pull
task/observability data. Cardinalize can also reuse Pentagi's Langfuse stack for
tracing (see cardinalize.observability).

Integration TODO:
  - GraphQL client against PENTAGI_GRAPHQL_URL
  - map Action → flow/task mutation; poll results → Evidence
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


class PentagiAdapter(EngineAdapter):
    name = "pentagi"
    source_license = "MIT"
    source_url = "https://github.com/vxcontrol/pentagi"

    def available(self) -> bool:
        return endpoint_env("PENTAGI_GRAPHQL_URL") is not None or engine_dir_present("pentagi")

    def capabilities(self) -> list[EngineCapability]:
        return [
            EngineCapability(phase=Phase.RECON, action_kinds=["flow"]),
            EngineCapability(phase=Phase.ATTACK_PATH, action_kinds=["flow"]),
            EngineCapability(phase=Phase.EXPLOIT, action_kinds=["flow"]),
        ]

    def execute(self, action: Action) -> EngineResult:
        raise EngineNotWired(
            "pentagi adapter: set PENTAGI_GRAPHQL_URL to a running Pentagi stack and "
            "wire the GraphQL flow mutation."
        )
