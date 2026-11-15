"""Python client + process manager for a headless CyberStrike server.

CyberStrike (a security-focused opencode fork) ships `cyberstrike serve`, a headless
HTTP server. This module starts it and talks to its REST API so Cardinalize can drive
it from Python — no TS/Bun bridge needed. Endpoints below were confirmed live against
the running server (v0.1 of this integration):

    GET  /global/health          -> {"healthy": true, "version": "..."}
    GET  /agent                  -> [{name, description, prompt}, ...]
    GET  /config/providers       -> {"providers": [...], "default": {...}}
    GET  /session                -> [session, ...]
    POST /session                -> {"id": "ses_...", ...}     (no body / key needed)
    POST /session/{id}/prompt    -> {"info": AssistantMessage, "parts": [...]}
                                    body needs {model:{providerID,modelID}, agent, parts}
    GET  /session/{id}/message   -> [{info, parts}, ...]

Starting `serve` requires: Bun, a successful `bun install` in engines/CyberStrike,
NODE_ENV=production, --conditions=browser, and CYBERSTRIKE_SERVER_PASSWORD set.
Running a prompt additionally needs a configured LLM provider (an API key).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx

from cardinalize.engines._detect import ENGINES_DIR


class CyberStrikeError(RuntimeError):
    pass


def _bun_path() -> str:
    found = shutil.which("bun")
    if found:
        return found
    guess = Path(os.environ.get("USERPROFILE", "")) / ".bun" / "bin" / "bun.exe"
    if guess.exists():
        return str(guess)
    raise CyberStrikeError("bun not found on PATH; install Bun to run the CyberStrike server")


class CyberStrikeServer:
    """Manage a headless CyberStrike server process and its HTTP API."""

    def __init__(
        self,
        base_url: str | None = None,
        port: int = 4096,
        hostname: str = "127.0.0.1",
        password: str | None = None,
        engine_dir: Path | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.port = port
        self.hostname = hostname
        self.base_url = base_url or f"http://{hostname}:{port}"
        self.password = password or os.environ.get("CYBERSTRIKE_SERVER_PASSWORD")
        self.engine_dir = engine_dir or (ENGINES_DIR / "CyberStrike")
        self._proc: subprocess.Popen[str] | None = None
        self._client = httpx.Client(base_url=self.base_url, timeout=timeout)

    # -- process lifecycle ------------------------------------------------- #
    def start(self, wait_ready: float = 60.0) -> str:
        """Spawn `cyberstrike serve` and block until it prints its listening line."""
        if not self.password:
            raise CyberStrikeError("CYBERSTRIKE_SERVER_PASSWORD is required to start the server")
        if not self.engine_dir.is_dir():
            raise CyberStrikeError(f"CyberStrike not found at {self.engine_dir} (run setup-engines)")

        env = {**os.environ, "NODE_ENV": "production", "CYBERSTRIKE_SERVER_PASSWORD": self.password}
        cmd = [
            _bun_path(), "run", "--cwd", "packages/cyberstrike", "--conditions=browser",
            "src/index.ts", "serve",
            "--port", str(self.port), "--hostname", self.hostname, "--print-logs",
        ]
        self._proc = subprocess.Popen(
            cmd, cwd=str(self.engine_dir), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        deadline = time.time() + wait_ready
        assert self._proc.stdout is not None
        while time.time() < deadline:
            line = self._proc.stdout.readline()
            if not line:
                if self._proc.poll() is not None:
                    raise CyberStrikeError("CyberStrike server exited before becoming ready")
                continue
            if "listening on http" in line:
                return self.base_url
        raise CyberStrikeError("timed out waiting for CyberStrike server to become ready")

    def stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None

    def __enter__(self) -> "CyberStrikeServer":
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
        self._client.close()

    # -- API --------------------------------------------------------------- #
    def health(self) -> dict[str, Any]:
        return self._client.get("/global/health").raise_for_status().json()

    def is_healthy(self) -> bool:
        try:
            return bool(self.health().get("healthy"))
        except (httpx.HTTPError, CyberStrikeError):
            return False

    def agents(self) -> list[dict[str, Any]]:
        return self._client.get("/agent").raise_for_status().json()

    def providers(self) -> dict[str, Any]:
        return self._client.get("/config/providers").raise_for_status().json()

    def has_provider(self) -> bool:
        return len(self.providers().get("providers", [])) > 0

    def create_session(self) -> str:
        data = self._client.post("/session", json={}).raise_for_status().json()
        return data["id"]

    def prompt(
        self,
        session_id: str,
        text: str,
        provider_id: str,
        model_id: str,
        agent: str = "cyberstrike",
    ) -> dict[str, Any]:
        """Send a message to the session (triggers the agent). Needs a real provider."""
        body = {
            "model": {"providerID": provider_id, "modelID": model_id},
            "agent": agent,
            "parts": [{"type": "text", "text": text}],
        }
        resp = self._client.post(f"/session/{session_id}/prompt", json=body, timeout=None)
        return resp.raise_for_status().json()

    def messages(self, session_id: str) -> list[dict[str, Any]]:
        return self._client.get(f"/session/{session_id}/message").raise_for_status().json()
