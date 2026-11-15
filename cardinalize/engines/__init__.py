"""Engine adapters.

Each upstream engine stays in its native language and runtime; an adapter wraps it
behind a uniform contract (:class:`EngineAdapter`). Adapters NEVER touch a target on
their own — the orchestrator authorizes every :class:`~cardinalize.models.Action`
through the safety guard first, then hands the approved action to the adapter.
"""

from cardinalize.engines.base import (
    EngineAdapter,
    EngineCapability,
    EngineNotWired,
    EngineResult,
    registry,
)

__all__ = [
    "EngineAdapter",
    "EngineCapability",
    "EngineNotWired",
    "EngineResult",
    "registry",
]
