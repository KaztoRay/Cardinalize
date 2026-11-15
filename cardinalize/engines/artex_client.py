"""Python client for a running ARTEX instance (AGPL-3.0, +usage restrictions).

Grounded in KaztoRay/artex-ko-plus source (read under ``engines/artex``):

* Go single binary serves a REST API on ``:8787`` (``cmd/artex/main.go`` ``-addr``);
  ``docker-compose.yml`` maps ``8787:8787``. Postgres via ``ARTEX_PG_DSN``.
* Auth (``server/auth.go`` + ``server/server.go``): JWT (HS256, 7-day). Routes:
    - ``GET  /api/auth/status``          — is a password set / am I authed
    - ``POST /api/auth/init``   {password}            — set the first password
    - ``POST /api/auth/login``  {username,password}   — returns a JWT token
  Token is sent as ``Authorization: Bearer <jwt>`` (also accepts ``artex_token``
  cookie or ``?token=`` for SSE).
* Tasks / dual-graph (``server/server.go``):
    - ``POST /api/tasks``  {description,goal,name}    — create a task (``createTask``)
    - ``GET  /api/tasks`` / ``GET /api/tasks/{id}``
    - ``POST /api/tasks/{id}/scope``  {host,kind}     — add a scope entry (allow|deny)
    - ``POST /api/tasks/{id}/control`` {action}       — start/stop/pause the planner
* Findings / exploration graph:
    - ``GET /api/exploration/findings``       — list (``FindingDTO``:
      ``id,name,severity,status,summary,evidence,assets``)
    - ``GET /api/exploration/findings/{id}``  — detail
    - ``GET /api/exploration/findings/{id}/defense`` — Sigma/Suricata defensive linkage

LICENSE / USAGE: ARTEX adds restrictions on top of AGPL — AUTHORIZED targets and
DEFENSIVE/RESEARCH purposes only. Any deployment including it is bound by that.
"""

from __future__ import annotations

import os
from typing import Any


class ArtexError(RuntimeError):
    pass


class ArtexAuthError(ArtexError):
    pass


class ArtexClient:
    """Talks to a running ARTEX REST API (auth, tasks, scope, findings)."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        token: str | None = None,
        username: str | None = None,
        password: str | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.base_url = (
            base_url or os.environ.get("ARTEX_API_URL") or "http://127.0.0.1:8787"
        ).rstrip("/")
        self.token = token or os.environ.get("ARTEX_TOKEN")
        # ARTEX is single-user; Cardinalize sets the operator login to "CARDINAL"
        # (backend auth.go + the web UI's api.login). Override with ARTEX_USERNAME.
        self.username = username or os.environ.get("ARTEX_USERNAME") or "CARDINAL"
        self.password = password or os.environ.get("ARTEX_PASSWORD")
        self.timeout = timeout
        self._client: Any | None = None

    # -- transport --------------------------------------------------------- #
    def _http(self) -> Any:
        if self._client is None:
            import httpx

            self._client = httpx.Client(base_url=self.base_url, timeout=self.timeout)
        return self._client

    def _auth_header(self) -> dict[str, str]:
        if not self.token:
            self.login()
        return {"Authorization": f"Bearer {self.token}"}

    # -- auth -------------------------------------------------------------- #
    def status(self) -> dict[str, Any]:
        r = self._http().get("/api/auth/status")
        r.raise_for_status()
        return r.json()

    def is_reachable(self) -> bool:
        try:
            return self._http().get("/api/auth/status").status_code < 500
        except Exception:
            return False

    def login(self) -> str:
        if self.token:
            return self.token
        if not self.password:
            raise ArtexAuthError(
                "ARTEX needs a credential: set ARTEX_TOKEN, or ARTEX_PASSWORD "
                "(+ optional ARTEX_USERNAME)."
            )
        r = self._http().post(
            "/api/auth/login", json={"username": self.username, "password": self.password}
        )
        if r.status_code >= 400:
            raise ArtexAuthError(f"ARTEX login failed: HTTP {r.status_code} {r.text[:200]}")
        data = r.json()
        token = data.get("token") or data.get("access_token") or data.get("jwt")
        if not token:
            raise ArtexAuthError(f"ARTEX login returned no token: {list(data)}")
        self.token = token
        return token

    def ensure_password(self, password: str) -> None:
        """First-run convenience: set the initial password if none is set yet."""
        st = self.status()
        if not st.get("initialized", st.get("has_password", True)):
            self._http().post("/api/auth/init", json={"password": password}).raise_for_status()

    # -- tasks / scope ----------------------------------------------------- #
    def create_task(self, description: str, goal: str = "", name: str = "") -> dict[str, Any]:
        r = self._http().post(
            "/api/tasks",
            json={"description": description, "goal": goal, "name": name},
            headers=self._auth_header(),
        )
        if r.status_code >= 400:
            raise ArtexError(f"createTask failed: HTTP {r.status_code} {r.text[:200]}")
        return r.json()

    def get_task(self, task_id: str) -> dict[str, Any]:
        r = self._http().get(f"/api/tasks/{task_id}", headers=self._auth_header())
        r.raise_for_status()
        return r.json()

    def add_scope(self, task_id: str, host: str, kind: str = "allow") -> Any:
        r = self._http().post(
            f"/api/tasks/{task_id}/scope",
            json={"host": host, "kind": kind},
            headers=self._auth_header(),
        )
        if r.status_code >= 400:
            raise ArtexError(f"addScope failed: HTTP {r.status_code} {r.text[:200]}")
        return r.json() if r.content else {}

    def control(self, task_id: str, action: str = "start") -> Any:
        r = self._http().post(
            f"/api/tasks/{task_id}/control",
            json={"action": action},
            headers=self._auth_header(),
        )
        if r.status_code >= 400:
            raise ArtexError(f"control({action}) failed: HTTP {r.status_code} {r.text[:200]}")
        return r.json() if r.content else {}

    # -- findings ---------------------------------------------------------- #
    def list_findings(self, task_id: str | None = None) -> list[dict[str, Any]]:
        params = {"task_id": task_id} if task_id else None
        r = self._http().get(
            "/api/exploration/findings", params=params, headers=self._auth_header()
        )
        r.raise_for_status()
        body = r.json()
        if isinstance(body, list):
            return body
        # some endpoints wrap in {items:[...]} or {findings:[...]}
        for key in ("items", "findings", "data"):
            if isinstance(body.get(key), list):
                return body[key]
        return []

    def get_finding(self, finding_id: str) -> dict[str, Any]:
        r = self._http().get(
            f"/api/exploration/findings/{finding_id}", headers=self._auth_header()
        )
        r.raise_for_status()
        return r.json()

    def get_finding_defense(self, finding_id: str) -> dict[str, Any]:
        """Sigma/Suricata/ATT&CK defensive artifacts for a finding (blue-team linkage)."""
        r = self._http().get(
            f"/api/exploration/findings/{finding_id}/defense", headers=self._auth_header()
        )
        if r.status_code >= 400:
            return {}
        return r.json() if r.content else {}
