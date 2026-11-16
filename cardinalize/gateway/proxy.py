"""The subscription gateway: a local header-injecting reverse proxy.

Engines point their LLM BaseURL at this gateway with a throwaway API key; the
gateway swaps in the subscription OAuth credentials and forwards upstream. Because
norma/LiteLLM/pentagi already speak the native wire formats (Anthropic Messages,
OpenAI Responses), the gateway needs NO format translation — only auth injection:

  * ``POST /claude/v1/messages``  -> api.anthropic.com/v1/messages
        drops x-api-key, sets Authorization: Bearer <claude oauth>,
        anthropic-beta: oauth-..., and (default on) ensures the system prompt
        leads with the Claude Code identity the OAuth backend requires.
  * ``POST /chatgpt/responses``   -> chatgpt.com/backend-api/codex/responses
        sets Authorization: Bearer <chatgpt oauth>, chatgpt-account-id,
        originator and OpenAI-Beta.

Control endpoints under ``/gateway`` drive login/status/logout/model-listing for
the GUI. Responses stream through unbuffered (chunked) so SSE works.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from .config import GatewayConfig
from .oauth import (
    ChatGPTOAuth,
    ClaudeOAuth,
    OAuthError,
    create_state,
    generate_pkce,
    parse_redirect_input,
)

logger = logging.getLogger(__name__)

# Hop-by-hop headers must not be forwarded (RFC 7230 §6.1).
_HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "content-length", "host",
})


def _default_models() -> dict[str, list[str]]:
    """Selectable models per provider. Overridable via env (comma lists); these
    are starting points — the actual set depends on the signed-in plan."""
    claude = os.getenv("CARDINALIZE_CLAUDE_MODELS",
                       "claude-opus-4-5,claude-sonnet-4-5,claude-haiku-4-5")
    chatgpt = os.getenv("CARDINALIZE_CHATGPT_MODELS",
                        "gpt-5.4,gpt-5.4-codex,gpt-5.4-mini")
    return {
        "claude": [m.strip() for m in claude.split(",") if m.strip()],
        "chatgpt": [m.strip() for m in chatgpt.split(",") if m.strip()],
    }


# --------------------------------------------------------------------------- #
# pure, unit-testable header/body transforms
# --------------------------------------------------------------------------- #
def filter_request_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _HOP_BY_HOP
            and k.lower() not in ("x-api-key", "authorization", "anthropic-version")}


def inject_claude_headers(base: dict[str, str], token: str, cfg: Any) -> dict[str, str]:
    out = dict(base)
    out["authorization"] = f"Bearer {token}"
    out["anthropic-version"] = cfg.anthropic_version
    # Merge our required oauth beta with any beta the client already asked for.
    betas = [b.strip() for b in out.pop("anthropic-beta", "").split(",") if b.strip()]
    if cfg.oauth_beta not in betas:
        betas.insert(0, cfg.oauth_beta)
    out["anthropic-beta"] = ",".join(betas)
    out["content-type"] = "application/json"
    return out


def inject_chatgpt_headers(base: dict[str, str], token: str, account_id: str,
                           cfg: Any) -> dict[str, str]:
    out = dict(base)
    out["authorization"] = f"Bearer {token}"
    out["chatgpt-account-id"] = account_id
    out["originator"] = cfg.originator
    out["openai-beta"] = "responses=experimental"
    out["content-type"] = "application/json"
    return out


def rewrite_claude_body(body: bytes, cfg: Any) -> bytes:
    """Ensure the Anthropic request's system prompt leads with the Claude Code
    identity line the OAuth backend requires. Leaves the body untouched when the
    behaviour is disabled or the body isn't the expected JSON object."""
    if not cfg.spoof_system:
        return body
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return body
    if not isinstance(payload, dict):
        return body
    lead = cfg.claude_code_system
    system = payload.get("system")
    if system is None or (isinstance(system, str) and not system.strip()):
        payload["system"] = lead
    elif isinstance(system, str):
        if not system.lstrip().startswith(lead):
            payload["system"] = f"{lead}\n\n{system}"
    elif isinstance(system, list):
        # Anthropic structured system: list of text blocks. Prepend one if absent.
        first_text = next((b.get("text", "") for b in system
                           if isinstance(b, dict) and b.get("type") == "text"), "")
        if not first_text.lstrip().startswith(lead):
            payload["system"] = [{"type": "text", "text": lead}, *system]
    else:
        return body
    return json.dumps(payload).encode("utf-8")


# --------------------------------------------------------------------------- #
# login sessions (in-flight PKCE state)
# --------------------------------------------------------------------------- #
class _CallbackServer:
    """One-shot localhost server that catches an OAuth redirect (ChatGPT)."""

    def __init__(self, host: str, port: int, path: str) -> None:
        self.result: dict[str, str | None] = {}
        self._event = threading.Event()
        self._path = path
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path != outer._path:
                    self.send_response(404)
                    self.end_headers()
                    return
                q = parse_qs(parsed.query)
                outer.result = {
                    "code": (q.get("code") or [None])[0],
                    "state": (q.get("state") or [None])[0],
                    "error": (q.get("error_description") or q.get("error") or [None])[0],
                }
                body = b"<html><body style='font-family:sans-serif;background:#111;color:#eee'>" \
                       b"<h2>Cardinalize</h2><p>Signed in. You can close this tab.</p></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                outer._event.set()

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def done(self) -> bool:
        return self._event.is_set()

    def shutdown(self) -> None:
        try:
            self._httpd.shutdown()
            self._httpd.server_close()
        except Exception:
            logger.debug("callback server shutdown failed", exc_info=True)


class LoginManager:
    """Tracks in-flight OAuth logins for both providers."""

    def __init__(self, app: GatewayApp) -> None:
        self._app = app
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def start_claude(self) -> dict[str, Any]:
        verifier, challenge = generate_pkce()
        state = create_state()
        login_id = create_state()
        url = self._app.claude.build_authorize_url(challenge, state)
        with self._lock:
            self._sessions[login_id] = {"provider": "claude", "verifier": verifier, "state": state}
        return {"login_id": login_id, "authorize_url": url,
                "instructions": "Authorize in the browser, then paste the code (code#state) back."}

    def complete_claude(self, login_id: str, pasted: str) -> dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(login_id)
        if not sess or sess.get("provider") != "claude":
            raise OAuthError("unknown_login", "login session not found or expired")
        code, returned_state = parse_redirect_input(pasted)
        if not code:
            raise OAuthError("no_code", "no authorization code found")
        if returned_state is not None and returned_state != sess["state"]:
            raise OAuthError("state_mismatch", "state did not match; possible CSRF")
        record = self._app.claude.exchange_code(code, sess["verifier"], state=sess["state"])
        self._app.claude.save_record(record)
        with self._lock:
            self._sessions.pop(login_id, None)
        return {"ok": True, "provider": "claude"}

    def start_chatgpt(self) -> dict[str, Any]:
        verifier, challenge = generate_pkce()
        state = create_state()
        login_id = create_state()
        url = self._app.chatgpt.build_authorize_url(challenge, state)
        cfg = self._app.cfg.chatgpt
        server: _CallbackServer | None
        try:
            server = _CallbackServer(cfg.callback_host, cfg.callback_port, cfg.callback_path)
        except OSError:
            server = None  # port busy -> manual paste only
        with self._lock:
            self._sessions[login_id] = {"provider": "chatgpt", "verifier": verifier,
                                        "state": state, "server": server}
        return {"login_id": login_id, "authorize_url": url, "auto_callback": server is not None,
                "instructions": ("A browser sign-in will complete automatically."
                                 if server else
                                 "Authorize in the browser, then paste the redirect URL back.")}

    def poll_chatgpt(self, login_id: str) -> dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(login_id)
        if not sess or sess.get("provider") != "chatgpt":
            raise OAuthError("unknown_login", "login session not found or expired")
        server: _CallbackServer | None = sess.get("server")
        if server is None or not server.done():
            return {"status": "pending"}
        res = server.result
        if res.get("error"):
            self._cleanup_chatgpt(login_id)
            raise OAuthError("oauth_error", str(res["error"]))
        if res.get("state") is None or res["state"] != sess["state"]:
            self._cleanup_chatgpt(login_id)
            raise OAuthError("state_mismatch", "state did not match; possible CSRF")
        record = self._app.chatgpt.exchange_code(res["code"], sess["verifier"])
        self._app.chatgpt.save_record(record)
        self._cleanup_chatgpt(login_id)
        return {"status": "done", "provider": "chatgpt"}

    def complete_chatgpt(self, login_id: str, pasted: str) -> dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(login_id)
        if not sess or sess.get("provider") != "chatgpt":
            raise OAuthError("unknown_login", "login session not found or expired")
        code, returned_state = parse_redirect_input(pasted)
        if not code:
            raise OAuthError("no_code", "no authorization code found")
        if returned_state is not None and returned_state != sess["state"]:
            raise OAuthError("state_mismatch", "state did not match; possible CSRF")
        record = self._app.chatgpt.exchange_code(code, sess["verifier"])
        self._app.chatgpt.save_record(record)
        self._cleanup_chatgpt(login_id)
        return {"ok": True, "provider": "chatgpt"}

    def _cleanup_chatgpt(self, login_id: str) -> None:
        with self._lock:
            sess = self._sessions.pop(login_id, None)
        if sess and sess.get("server"):
            sess["server"].shutdown()


# --------------------------------------------------------------------------- #
# the application
# --------------------------------------------------------------------------- #
class GatewayApp:
    def __init__(self, cfg: GatewayConfig | None = None,
                 claude: ClaudeOAuth | None = None,
                 chatgpt: ChatGPTOAuth | None = None,
                 http_client: httpx.Client | None = None) -> None:
        self.cfg = cfg or GatewayConfig()
        self.claude = claude or ClaudeOAuth(self.cfg.claude)
        self.chatgpt = chatgpt or ChatGPTOAuth(self.cfg.chatgpt)
        self.logins = LoginManager(self)
        self._client = http_client or httpx.Client(timeout=self.cfg.request_timeout_s)

    # -- status ----------------------------------------------------------- #
    def status(self) -> dict[str, Any]:
        c = self.claude.read_record()
        g = self.chatgpt.read_record()
        return {
            "base_url": self.cfg.base_url,
            "endpoints": {
                "claude": {"format": "anthropic", "base_url": self.cfg.claude_base_url},
                "chatgpt": {"format": "openai-responses", "base_url": self.cfg.chatgpt_base_url},
            },
            "providers": {
                "claude": {"authenticated": c is not None,
                           "scope": (c or {}).get("scope"),
                           "expires_at": (c or {}).get("expires_at")},
                "chatgpt": {"authenticated": g is not None,
                            "account_id": (g or {}).get("account_id"),
                            "expires_at": (g or {}).get("expires_at")},
            },
            "models": _default_models(),
        }

    # -- proxying --------------------------------------------------------- #
    def forward_claude(self, path: str, headers: dict[str, str], body: bytes) -> httpx.Response:
        token = self.claude.get_valid_token()
        upstream = f"{self.cfg.claude.backend_url}{path}"
        out_headers = inject_claude_headers(filter_request_headers(headers), token, self.cfg.claude)
        out_body = rewrite_claude_body(body, self.cfg.claude) if path.endswith("/messages") else body
        return self._stream_request(upstream, out_headers, out_body)

    def forward_chatgpt(self, path: str, headers: dict[str, str], body: bytes) -> httpx.Response:
        token, account_id = self.chatgpt.get_valid_token()
        upstream = f"{self.cfg.chatgpt.backend_url}{path}"
        out_headers = inject_chatgpt_headers(filter_request_headers(headers), token,
                                             account_id, self.cfg.chatgpt)
        return self._stream_request(upstream, out_headers, body)

    def _stream_request(self, url: str, headers: dict[str, str], body: bytes) -> httpx.Response:
        req = self._client.build_request("POST", url, headers=headers, content=body)
        return self._client.send(req, stream=True)

    def close(self) -> None:
        self._client.close()


# --------------------------------------------------------------------------- #
# HTTP handler
# --------------------------------------------------------------------------- #
def build_handler(app: GatewayApp) -> type[BaseHTTPRequestHandler]:
    claude_mount = app.cfg.claude_mount
    chatgpt_mount = app.cfg.chatgpt_mount

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "Cardinalize-Gateway/1.0"

        def log_message(self, fmt: str, *args: Any) -> None:
            logger.info("gateway %s", fmt % args)

        # -- helpers ---------------------------------------------------- #
        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length > 0 else b""

        def _req_headers(self) -> dict[str, str]:
            return {k: v for k, v in self.headers.items()}

        def _send_json(self, obj: Any, status: int = 200) -> None:
            data = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _send_error_json(self, exc: Exception, status: int = 502) -> None:
            code = getattr(exc, "code", "error")
            self._send_json({"error": {"type": code, "message": str(exc)}}, status)

        def _relay(self, resp: httpx.Response) -> None:
            """Relay an upstream streaming response using chunked transfer."""
            try:
                self.send_response(resp.status_code)
                for k, v in resp.headers.items():
                    if k.lower() in _HOP_BY_HOP or k.lower() == "content-length":
                        continue
                    self.send_header(k, v)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for chunk in resp.iter_raw():
                    if not chunk:
                        continue
                    self.wfile.write(f"{len(chunk):X}\r\n".encode("ascii"))
                    self.wfile.write(chunk)
                    self.wfile.write(b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            finally:
                resp.close()

        # -- routing ---------------------------------------------------- #
        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/gateway/status" or path == "/gateway/health":
                self._send_json(app.status())
                return
            if path == "/gateway/models":
                self._send_json(_default_models())
                return
            if path == "/gateway/login/chatgpt/poll":
                q = parse_qs(parsed.query)
                login_id = (q.get("login_id") or [""])[0]
                try:
                    self._send_json(app.logins.poll_chatgpt(login_id))
                except OAuthError as exc:
                    self._send_error_json(exc, 400)
                return
            self._send_json({"error": {"type": "not_found", "message": path}}, 404)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            # control endpoints
            if path.startswith("/gateway/"):
                self._handle_control(path)
                return
            # proxy endpoints
            if path.startswith(claude_mount + "/") or path == claude_mount:
                sub = path[len(claude_mount):] or "/"
                self._proxy(lambda b, h: app.forward_claude(sub, h, b))
                return
            if path.startswith(chatgpt_mount + "/") or path == chatgpt_mount:
                sub = path[len(chatgpt_mount):] or "/"
                self._proxy(lambda b, h: app.forward_chatgpt(sub, h, b))
                return
            self._send_json({"error": {"type": "not_found", "message": path}}, 404)

        def _proxy(self, fn: Any) -> None:
            body = self._read_body()
            headers = self._req_headers()
            try:
                resp = fn(body, headers)
            except OAuthError as exc:
                self._send_error_json(exc, 401)
                return
            except httpx.HTTPError as exc:
                self._send_error_json(exc, 502)
                return
            self._relay(resp)

        def _handle_control(self, path: str) -> None:
            body = self._read_body()
            try:
                payload = json.loads(body) if body else {}
            except ValueError:
                payload = {}
            try:
                if path == "/gateway/login/claude/start":
                    self._send_json(app.logins.start_claude())
                elif path == "/gateway/login/claude/complete":
                    self._send_json(app.logins.complete_claude(
                        payload.get("login_id", ""), payload.get("code") or payload.get("redirect", "")))
                elif path == "/gateway/login/chatgpt/start":
                    self._send_json(app.logins.start_chatgpt())
                elif path == "/gateway/login/chatgpt/complete":
                    self._send_json(app.logins.complete_chatgpt(
                        payload.get("login_id", ""), payload.get("code") or payload.get("redirect", "")))
                elif path == "/gateway/logout/claude":
                    app.claude.logout()
                    self._send_json({"ok": True})
                elif path == "/gateway/logout/chatgpt":
                    app.chatgpt.logout()
                    self._send_json({"ok": True})
                else:
                    self._send_json({"error": {"type": "not_found", "message": path}}, 404)
            except OAuthError as exc:
                self._send_error_json(exc, 400)

    return Handler
