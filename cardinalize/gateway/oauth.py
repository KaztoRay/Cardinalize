"""Subscription OAuth flows (PKCE) for Claude and ChatGPT.

Both providers use OAuth 2.0 + PKCE (S256). The ChatGPT flow mirrors strix's
``codex`` module exactly (OpenAI's Codex CLI client) and shares strix's token file,
so one sign-in serves both strix-native runs and the gateway. The Claude flow uses
Claude Code's reverse-engineered public client with a manual-paste redirect.

Nothing here is officially supported by either vendor; see ``config`` for the
caveat. These classes never *decide* anything about a finding — they only mint and
refresh the access tokens the proxy injects.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
from typing import Any

import httpx

from .config import ChatGPTConfig, ClaudeConfig
from .store import TokenStore

_TOKEN_TIMEOUT = 30.0
_EXPIRY_SKEW_S = 300  # refresh this many seconds before actual expiry


class OAuthError(Exception):
    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def generate_pkce() -> tuple[str, str]:
    """Return ``(verifier, challenge)`` for an S256 PKCE exchange."""
    verifier = _b64url(secrets.token_bytes(64))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def create_state() -> str:
    return secrets.token_hex(16)


def parse_redirect_input(value: str) -> tuple[str | None, str | None]:
    """Extract ``(code, state)`` from a pasted redirect URL, ``code#state``,
    query string, or bare code."""
    value = (value or "").strip()
    if not value:
        return None, None
    try:
        parsed = urllib.parse.urlparse(value)
        if parsed.scheme and parsed.query:
            q = urllib.parse.parse_qs(parsed.query)
            return _first(q, "code"), _first(q, "state")
    except ValueError:
        pass
    if "#" in value:
        code, _, state = value.partition("#")
        return code or None, state or None
    if "code=" in value:
        q = urllib.parse.parse_qs(value)
        return _first(q, "code"), _first(q, "state")
    return value, None


def _first(q: dict[str, list[str]], key: str) -> str | None:
    v = q.get(key)
    return v[0] if v else None


def _decode_jwt_payload(token: str | None) -> dict[str, Any] | None:
    if not token or token.count(".") != 2:
        return None
    payload_b64 = token.split(".")[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + padding))
    except (ValueError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


# --------------------------------------------------------------------------- #
# ChatGPT (OpenAI Codex)
# --------------------------------------------------------------------------- #
class ChatGPTOAuth:
    PROVIDER = "codex"

    def __init__(self, cfg: ChatGPTConfig | None = None, store: TokenStore | None = None,
                 client: httpx.Client | None = None) -> None:
        self.cfg = cfg or ChatGPTConfig()
        self.store = store or TokenStore(self.cfg.token_file)
        self._client = client

    # -- flow ------------------------------------------------------------- #
    def build_authorize_url(self, challenge: str, state: str) -> str:
        params = {
            "response_type": "code",
            "client_id": self.cfg.client_id,
            "redirect_uri": self.cfg.redirect_uri,
            "scope": self.cfg.scope,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "id_token_add_organizations": "true",
            "codex_cli_simplified_flow": "true",
            "originator": self.cfg.originator,
        }
        return f"{self.cfg.authorize_url}?{urllib.parse.urlencode(params)}"

    def exchange_code(self, code: str, verifier: str) -> dict[str, Any]:
        data = self._post_form({
            "grant_type": "authorization_code",
            "client_id": self.cfg.client_id,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": self.cfg.redirect_uri,
        })
        return self._record(data)

    def refresh(self, refresh_token: str) -> dict[str, Any]:
        data = self._post_form({
            "grant_type": "refresh_token",
            "client_id": self.cfg.client_id,
            "refresh_token": refresh_token,
        })
        return self._record(data, refresh_fallback=refresh_token)

    # -- records / storage ------------------------------------------------ #
    def read_record(self) -> dict[str, Any] | None:
        rec = self.store.get(self.PROVIDER)
        if not isinstance(rec, dict) or rec.get("type") != "oauth":
            return None
        if not (rec.get("access") and rec.get("refresh") and rec.get("account_id")):
            return None
        return rec

    def save_record(self, record: dict[str, Any]) -> None:
        self.store.put(self.PROVIDER, record)

    def logout(self) -> None:
        self.store.delete(self.PROVIDER)

    def is_authenticated(self) -> bool:
        return self.read_record() is not None

    def get_valid_token(self) -> tuple[str, str]:
        """Return ``(access_token, account_id)``, refreshing if near expiry."""
        rec = self.read_record()
        if rec is None:
            raise OAuthError("not_authenticated", "not signed in to ChatGPT")
        if not _near_expiry(rec):
            return rec["access"], rec["account_id"]
        with self.store.refresh_guard(self.PROVIDER):
            rec = self.read_record()
            if rec is None:
                raise OAuthError("not_authenticated", "not signed in to ChatGPT")
            if not _near_expiry(rec):
                return rec["access"], rec["account_id"]
            refreshed = self.refresh(rec["refresh"])
            self.save_record(refreshed)
            return refreshed["access"], refreshed["account_id"]

    # -- internals -------------------------------------------------------- #
    def _record(self, data: dict[str, Any], refresh_fallback: str | None = None) -> dict[str, Any]:
        access = data.get("access_token")
        refresh = data.get("refresh_token") or refresh_fallback
        if not isinstance(access, str) or not access:
            raise OAuthError("bad_response", "token response missing access_token")
        if not isinstance(refresh, str) or not refresh:
            raise OAuthError("bad_response", "token response missing refresh_token")
        account_id = self._account_id(access) or self._account_id(
            data.get("id_token") if isinstance(data.get("id_token"), str) else None)
        if not account_id:
            raise OAuthError("no_account_id", "could not read chatgpt_account_id from token")
        expires_in = data.get("expires_in")
        ttl = expires_in if isinstance(expires_in, (int, float)) else 3600
        return {
            "type": "oauth", "provider": self.PROVIDER,
            "access": access, "refresh": refresh,
            "account_id": account_id, "expires_at": time.time() + ttl,
        }

    def _account_id(self, token: str | None) -> str | None:
        payload = _decode_jwt_payload(token)
        if not payload:
            return None
        auth = payload.get(self.cfg.account_claim)
        if isinstance(auth, dict):
            acc = auth.get("chatgpt_account_id")
            if isinstance(acc, str) and acc:
                return acc
        orgs = payload.get("organizations")
        if isinstance(orgs, list) and orgs and isinstance(orgs[0], dict):
            oid = orgs[0].get("id")
            if isinstance(oid, str) and oid:
                return oid
        return None

    def _post_form(self, payload: dict[str, str]) -> dict[str, Any]:
        return _post(self._client, self.cfg.token_url, data=payload,
                     headers={"Accept": "application/json"})


# --------------------------------------------------------------------------- #
# Claude (Anthropic / Claude Code)
# --------------------------------------------------------------------------- #
class ClaudeOAuth:
    PROVIDER = "claude"

    def __init__(self, cfg: ClaudeConfig | None = None, store: TokenStore | None = None,
                 client: httpx.Client | None = None) -> None:
        self.cfg = cfg or ClaudeConfig()
        self.store = store or TokenStore(self.cfg.token_file)
        self._client = client

    def build_authorize_url(self, challenge: str, state: str) -> str:
        params = {
            "code": "true",                       # Claude Code requests the code be shown
            "client_id": self.cfg.client_id,
            "response_type": "code",
            "redirect_uri": self.cfg.redirect_uri,
            "scope": self.cfg.scope,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
        }
        return f"{self.cfg.authorize_url}?{urllib.parse.urlencode(params)}"

    def exchange_code(self, code: str, verifier: str, state: str | None = None) -> dict[str, Any]:
        body = {
            "grant_type": "authorization_code",
            "client_id": self.cfg.client_id,
            "code": code,
            "redirect_uri": self.cfg.redirect_uri,
            "code_verifier": verifier,
        }
        if state:
            body["state"] = state
        data = self._post_json(body)
        return self._record(data)

    def refresh(self, refresh_token: str) -> dict[str, Any]:
        data = self._post_json({
            "grant_type": "refresh_token",
            "client_id": self.cfg.client_id,
            "refresh_token": refresh_token,
        })
        return self._record(data, refresh_fallback=refresh_token)

    def read_record(self) -> dict[str, Any] | None:
        rec = self.store.get(self.PROVIDER)
        if not isinstance(rec, dict) or rec.get("type") != "oauth":
            return None
        if not (rec.get("access") and rec.get("refresh")):
            return None
        return rec

    def save_record(self, record: dict[str, Any]) -> None:
        self.store.put(self.PROVIDER, record)

    def logout(self) -> None:
        self.store.delete(self.PROVIDER)

    def is_authenticated(self) -> bool:
        return self.read_record() is not None

    def get_valid_token(self) -> str:
        """Return a fresh access token, refreshing if near expiry."""
        rec = self.read_record()
        if rec is None:
            raise OAuthError("not_authenticated", "not signed in to Claude")
        if not _near_expiry(rec):
            return rec["access"]
        with self.store.refresh_guard(self.PROVIDER):
            rec = self.read_record()
            if rec is None:
                raise OAuthError("not_authenticated", "not signed in to Claude")
            if not _near_expiry(rec):
                return rec["access"]
            refreshed = self.refresh(rec["refresh"])
            self.save_record(refreshed)
            return refreshed["access"]

    def _record(self, data: dict[str, Any], refresh_fallback: str | None = None) -> dict[str, Any]:
        access = data.get("access_token")
        refresh = data.get("refresh_token") or refresh_fallback
        if not isinstance(access, str) or not access:
            raise OAuthError("bad_response", "token response missing access_token")
        if not isinstance(refresh, str) or not refresh:
            raise OAuthError("bad_response", "token response missing refresh_token")
        expires_in = data.get("expires_in")
        ttl = expires_in if isinstance(expires_in, (int, float)) else 3600
        rec: dict[str, Any] = {
            "type": "oauth", "provider": self.PROVIDER,
            "access": access, "refresh": refresh,
            "expires_at": time.time() + ttl,
        }
        scope = data.get("scope")
        if isinstance(scope, str):
            rec["scope"] = scope
        return rec

    def _post_json(self, body: dict[str, str]) -> dict[str, Any]:
        return _post(self._client, self.cfg.token_url, json_body=body,
                     headers={"Accept": "application/json"})


# --------------------------------------------------------------------------- #
# shared helpers
# --------------------------------------------------------------------------- #
def _near_expiry(record: dict[str, Any]) -> bool:
    expires_at = record.get("expires_at")
    if not isinstance(expires_at, (int, float)):
        return True
    return expires_at - _EXPIRY_SKEW_S <= time.time()


def _post(client: httpx.Client | None, url: str, *, data: dict[str, str] | None = None,
          json_body: dict[str, str] | None = None, headers: dict[str, str]) -> dict[str, Any]:
    owns = client is None
    client = client or httpx.Client(timeout=_TOKEN_TIMEOUT)
    try:
        resp = client.post(url, data=data, json=json_body, headers=headers)
    except httpx.HTTPError as exc:
        raise OAuthError("unavailable", str(exc)) from exc
    finally:
        if owns:
            client.close()
    if resp.status_code >= 400:
        raise OAuthError("token_http_error", f"HTTP {resp.status_code}: {resp.text[:300]}")
    try:
        parsed = resp.json()
    except ValueError as exc:
        raise OAuthError("bad_response", "token endpoint returned non-JSON") from exc
    if not isinstance(parsed, dict):
        raise OAuthError("bad_response", "token endpoint returned non-object")
    return parsed
