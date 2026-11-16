"""Unified LLM access with per-role model routing.

Anti-hallucination design choices live here too:
  - Different roles map to different models: strong reasoning for PLANNER and
    DISCONFIRMER, cheap/local for PARSER. (PentestGPT-style role split.)
  - Any OpenAI-compatible or LiteLLM-supported provider works (cloud or local).
  - The verifier never calls this to DECIDE a finding — the LLM only proposes.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class LLMRole(str, Enum):
    PLANNER = "planner"            # proposes actions / attack paths (strong model)
    HYPOTHESIZER = "hypothesizer"  # proposes vuln hypotheses from observations
    DISCONFIRMER = "disconfirmer"  # adversarially tries to refute (strong model)
    PARSER = "parser"             # summarizes/parses tool output (cheap/local ok)
    REPORTER = "reporter"         # drafts human-readable report text


class RoleModelMap(BaseModel):
    """Maps each role to a LiteLLM model id. Sensible defaults; override per deploy.

    Examples of model ids: "anthropic/claude-opus-5-5", "openai/gpt-...",
    "gemini/gemini-...", "ollama/llama3.1", "openrouter/...".
    """

    models: dict[str, str] = Field(default_factory=lambda: {
        LLMRole.PLANNER.value: "anthropic/claude-opus-5-5",
        LLMRole.HYPOTHESIZER.value: "anthropic/claude-sonnet-5-5",
        LLMRole.DISCONFIRMER.value: "anthropic/claude-opus-5-5",
        LLMRole.PARSER.value: "anthropic/claude-haiku-5-5",
        LLMRole.REPORTER.value: "anthropic/claude-sonnet-5-5",
    })
    api_base: str | None = None   # for local/self-hosted (Ollama, LM Studio, vLLM)
    api_key: str | None = None    # explicit key; dummy value when routing via the gateway

    def model_for(self, role: LLMRole) -> str:
        return self.models.get(role.value, self.models[LLMRole.PLANNER.value])

    @classmethod
    def via_claude_subscription(
        cls, gateway_claude_base_url: str, *, model: str = "anthropic/claude-opus-4-5"
    ) -> RoleModelMap:
        """Route every role through the Cardinalize gateway's Claude (Anthropic)
        mount, i.e. a claude.ai subscription instead of a metered API key.

        LiteLLM's anthropic provider POSTs to ``{api_base}/v1/messages`` with an
        ``x-api-key`` header; the gateway strips that and injects the OAuth bearer,
        so the key here is an ignored placeholder.
        """
        return cls(
            models={role.value: model for role in LLMRole},
            api_base=gateway_claude_base_url,
            api_key="cardinalize-gateway-oauth",
        )


class LLMProvider:
    def __init__(self, role_map: RoleModelMap | None = None) -> None:
        self.role_map = role_map or RoleModelMap()

    def complete(
        self,
        role: LLMRole,
        system: str,
        user: str,
        temperature: float = 0.2,
        **kwargs: object,
    ) -> str:
        """Route a completion to the role's model via LiteLLM.

        Imported lazily so the package imports without litellm installed (the
        host scaffolding machine may lack it).
        """
        try:
            from litellm import completion  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError(
                "litellm is not installed; `pip install -e .` on a machine with the "
                "toolchain to enable live LLM calls"
            ) from exc

        model = self.role_map.model_for(role)
        extra: dict[str, object] = {}
        if self.role_map.api_key:
            extra["api_key"] = self.role_map.api_key
        resp = completion(
            model=model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            temperature=temperature,
            api_base=self.role_map.api_base,
            **extra,
            **kwargs,  # type: ignore[arg-type]
        )
        return resp["choices"][0]["message"]["content"]
