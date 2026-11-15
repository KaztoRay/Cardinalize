"""Python client for a running Pentagi stack (MIT) over its GraphQL API.

Grounded in vxcontrol/pentagi source (read under ``engines/pentagi``):

* Backend (Go/gqlgen) listens on ``8443`` (HTTPS) — ``docker-compose.yml`` maps
  ``${PENTAGI_LISTEN_IP:-127.0.0.1}:${PENTAGI_LISTEN_PORT:-8443}:8443``.
* Router (``backend/pkg/server/router.go``): base path ``/api/v1``; GraphQL is
  ``Any /api/v1/graphql`` (``setGraphqlGroup``); login is ``POST /api/v1/auth/login``
  (``registerAuthRoutes``) returning a JWT used as ``Authorization: Bearer <jwt>``.
* Schema (``backend/pkg/graph/schema.graphqls``):
    - ``Mutation createFlow(modelProvider: String!, input: String!, resourceIds: [ID!]): Flow!``
    - ``Mutation stopFlow(flowId: ID!): ResultType!``
    - ``Query flow(flowId: ID!): Flow!`` / ``Query tasks(flowId: ID!): [Task!]``
    - ``Flow { id title status ... }``; ``StatusType = created|running|waiting|finished|failed``
    - ``Task { id title status input result subtasks }``;
      ``Subtask { id status title description result }``
    - ``modelProvider`` is a ``ProviderType`` string: openai|anthropic|gemini|bedrock|
      ollama|deepseek|glm|kimi|qwen|minimax|mistral|xai.

Pentagi is deployed with a self-signed cert on localhost, so TLS verification defaults
off for loopback hosts (override with ``verify=True`` / ``PENTAGI_TLS_VERIFY=1``).
"""

from __future__ import annotations

import os
from typing import Any


class PentagiError(RuntimeError):
    pass


class PentagiAuthError(PentagiError):
    pass


TERMINAL_STATUSES = frozenset({"finished", "failed"})


def _default_verify(base_url: str) -> bool:
    if os.environ.get("PENTAGI_TLS_VERIFY") == "1":
        return True
    return not any(h in base_url for h in ("127.0.0.1", "localhost", "::1"))


class PentagiClient:
    """Talks to a running Pentagi backend's GraphQL + auth endpoints."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        token: str | None = None,
        email: str | None = None,
        password: str | None = None,
        verify: bool | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.base_url = (base_url or os.environ.get("PENTAGI_URL") or "https://127.0.0.1:8443").rstrip("/")
        self.graphql_url = f"{self.base_url}/api/v1/graphql"
        self.login_url = f"{self.base_url}/api/v1/auth/login"
        self.token = token or os.environ.get("PENTAGI_API_TOKEN")
        self.email = email or os.environ.get("PENTAGI_EMAIL")
        self.password = password or os.environ.get("PENTAGI_PASSWORD")
        self.verify = _default_verify(self.base_url) if verify is None else verify
        self.timeout = timeout
        self._client: Any | None = None

    # -- transport --------------------------------------------------------- #
    def _http(self) -> Any:
        if self._client is None:
            import httpx

            self._client = httpx.Client(verify=self.verify, timeout=self.timeout)
        return self._client

    def _auth_header(self) -> dict[str, str]:
        if not self.token:
            self.login()
        return {"Authorization": f"Bearer {self.token}"}

    def login(self) -> str:
        if self.token:
            return self.token
        if not (self.email and self.password):
            raise PentagiAuthError(
                "Pentagi needs credentials: set PENTAGI_API_TOKEN, or PENTAGI_EMAIL + "
                "PENTAGI_PASSWORD."
            )
        resp = self._http().post(
            self.login_url, json={"email": self.email, "password": self.password}
        )
        if resp.status_code >= 400:
            raise PentagiAuthError(f"Pentagi login failed: HTTP {resp.status_code} {resp.text[:200]}")
        data = resp.json()
        token = data.get("token") or data.get("access_token") or data.get("jwt")
        if not token:
            raise PentagiAuthError(f"Pentagi login returned no token: {list(data)}")
        self.token = token
        return token

    def is_reachable(self) -> bool:
        try:
            # /api/v1/info is public (publicGroup.GET("/info", ...))
            r = self._http().get(f"{self.base_url}/api/v1/info")
            return r.status_code < 500
        except Exception:
            return False

    # -- GraphQL ----------------------------------------------------------- #
    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self._http().post(
            self.graphql_url,
            json={"query": query, "variables": variables or {}},
            headers=self._auth_header(),
        )
        if resp.status_code >= 400:
            raise PentagiError(f"GraphQL HTTP {resp.status_code}: {resp.text[:300]}")
        body = resp.json()
        if body.get("errors"):
            raise PentagiError(f"GraphQL errors: {body['errors']}")
        return body.get("data") or {}

    def create_flow(self, model_provider: str, input_text: str) -> dict[str, Any]:
        q = (
            "mutation($mp:String!,$in:String!){"
            "createFlow(modelProvider:$mp,input:$in){id title status}}"
        )
        data = self.graphql(q, {"mp": model_provider, "in": input_text})
        return data["createFlow"]

    def get_flow(self, flow_id: str) -> dict[str, Any]:
        q = "query($id:ID!){flow(flowId:$id){id title status}}"
        return self.graphql(q, {"id": flow_id})["flow"]

    def get_tasks(self, flow_id: str) -> list[dict[str, Any]]:
        q = (
            "query($id:ID!){tasks(flowId:$id){id title status input result "
            "subtasks{id status title description result}}}"
        )
        return self.graphql(q, {"id": flow_id}).get("tasks") or []

    def stop_flow(self, flow_id: str) -> Any:
        return self.graphql("mutation($id:ID!){stopFlow(flowId:$id)}", {"id": flow_id})
