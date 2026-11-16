"""Gateway tests — OAuth flows, token store, and the proxy's header/body transforms.

No network and no real credentials: the token endpoints are served by an
httpx.MockTransport, and the ChatGPT account id is read from a hand-built
(unsigned) JWT payload.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import time

import httpx
import pytest

from cardinalize.gateway.config import ChatGPTConfig, ClaudeConfig, GatewayConfig
from cardinalize.gateway.oauth import (
    ChatGPTOAuth,
    ClaudeOAuth,
    OAuthError,
    generate_pkce,
    parse_redirect_input,
)
from cardinalize.gateway.proxy import (
    GatewayApp,
    filter_request_headers,
    inject_chatgpt_headers,
    inject_claude_headers,
    rewrite_claude_body,
)
from cardinalize.gateway.store import TokenStore


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _jwt_with_account(account_id: str) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    payload = {"https://api.openai.com/auth": {"chatgpt_account_id": account_id}}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{header}.{body}.sig"


def _store(tmp_path, name="auth.json") -> TokenStore:
    return TokenStore(tmp_path / name)


# --------------------------------------------------------------------------- #
# PKCE + redirect parsing
# --------------------------------------------------------------------------- #
def test_pkce_is_s256_and_urlsafe():
    verifier, challenge = generate_pkce()
    assert "=" not in verifier and "=" not in challenge
    assert "+" not in challenge and "/" not in challenge
    v2, _ = generate_pkce()
    assert verifier != v2  # random each time


@pytest.mark.parametrize("value,expected", [
    ("abc#xyz", ("abc", "xyz")),
    ("https://cb/callback?code=A&state=B", ("A", "B")),
    ("code=A&state=B", ("A", "B")),
    ("barecode", ("barecode", None)),
    ("", (None, None)),
])
def test_parse_redirect_input(value, expected):
    assert parse_redirect_input(value) == expected


# --------------------------------------------------------------------------- #
# token store
# --------------------------------------------------------------------------- #
def test_token_store_roundtrip_and_perms(tmp_path):
    s = _store(tmp_path)
    s.put("claude", {"type": "oauth", "access": "a", "refresh": "r"})
    assert s.get("claude")["access"] == "a"
    mode = stat.S_IMODE(os.stat(s.path).st_mode)
    assert mode == 0o600
    s.delete("claude")
    assert s.get("claude") is None
    assert not s.path.exists()  # last record removed -> file gone


# --------------------------------------------------------------------------- #
# Claude OAuth
# --------------------------------------------------------------------------- #
def test_claude_exchange_and_refresh(tmp_path):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        grant = seen["body"]["grant_type"]
        if grant == "authorization_code":
            return httpx.Response(200, json={"access_token": "acc1", "refresh_token": "ref1",
                                             "expires_in": 3600, "scope": "user:inference"})
        return httpx.Response(200, json={"access_token": "acc2", "expires_in": 3600})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    oauth = ClaudeOAuth(ClaudeConfig(), _store(tmp_path), client=client)
    rec = oauth.exchange_code("the-code", "the-verifier", state="st")
    assert seen["body"]["code_verifier"] == "the-verifier"
    assert rec["access"] == "acc1" and rec["refresh"] == "ref1"
    oauth.save_record(rec)

    # force near-expiry -> get_valid_token refreshes, keeps old refresh token
    rec["expires_at"] = time.time() - 1
    oauth.save_record(rec)
    token = oauth.get_valid_token()
    assert token == "acc2"
    assert oauth.read_record()["refresh"] == "ref1"  # not rotated -> fallback kept


def test_claude_not_authenticated(tmp_path):
    oauth = ClaudeOAuth(ClaudeConfig(), _store(tmp_path))
    with pytest.raises(OAuthError):
        oauth.get_valid_token()


def test_claude_token_http_error_is_oautherror(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text="bad_verifier")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    oauth = ClaudeOAuth(ClaudeConfig(), _store(tmp_path), client=client)
    with pytest.raises(OAuthError) as ei:
        oauth.exchange_code("c", "v")
    assert ei.value.code == "token_http_error"


# --------------------------------------------------------------------------- #
# ChatGPT OAuth
# --------------------------------------------------------------------------- #
def test_chatgpt_exchange_reads_account_from_jwt(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        # token endpoint receives form-encoded body
        assert b"grant_type=authorization_code" in request.content
        return httpx.Response(200, json={
            "access_token": _jwt_with_account("acct-123"),
            "refresh_token": "ref", "expires_in": 3600,
        })

    client = httpx.Client(transport=httpx.MockTransport(handler))
    oauth = ChatGPTOAuth(ChatGPTConfig(token_file=tmp_path / "strix.json"), client=client)
    oauth.store = _store(tmp_path, "strix.json")
    rec = oauth.exchange_code("code", "verifier")
    assert rec["account_id"] == "acct-123"
    oauth.save_record(rec)
    tok, acct = oauth.get_valid_token()
    assert tok == rec["access"] and acct == "acct-123"


# --------------------------------------------------------------------------- #
# proxy transforms (pure)
# --------------------------------------------------------------------------- #
def test_filter_request_headers_strips_auth_and_hop():
    src = {"x-api-key": "secret", "Authorization": "Bearer x", "Host": "h",
           "Content-Length": "5", "anthropic-version": "2023-06-01",
           "X-Keep": "yes", "anthropic-beta": "foo"}
    out = filter_request_headers(src)
    assert "x-api-key" not in out and "Authorization" not in out
    assert "Host" not in out and "Content-Length" not in out
    assert out["X-Keep"] == "yes" and out["anthropic-beta"] == "foo"


def test_inject_claude_headers_merges_beta():
    cfg = ClaudeConfig()
    out = inject_claude_headers({"anthropic-beta": "client-beta"}, "TOK", cfg)
    assert out["authorization"] == "Bearer TOK"
    assert out["anthropic-version"] == cfg.anthropic_version
    betas = out["anthropic-beta"].split(",")
    assert cfg.oauth_beta in betas and "client-beta" in betas


def test_inject_chatgpt_headers():
    cfg = ChatGPTConfig()
    out = inject_chatgpt_headers({}, "TOK", "acct-1", cfg)
    assert out["authorization"] == "Bearer TOK"
    assert out["chatgpt-account-id"] == "acct-1"
    assert out["originator"] == cfg.originator
    assert out["openai-beta"] == "responses=experimental"


def test_rewrite_claude_body_string_system_prepends_identity():
    cfg = ClaudeConfig()
    body = json.dumps({"system": "Be a pentester.", "messages": []}).encode()
    out = json.loads(rewrite_claude_body(body, cfg))
    assert out["system"].startswith(cfg.claude_code_system)
    assert "Be a pentester." in out["system"]


def test_rewrite_claude_body_missing_system_sets_identity():
    cfg = ClaudeConfig()
    out = json.loads(rewrite_claude_body(json.dumps({"messages": []}).encode(), cfg))
    assert out["system"] == cfg.claude_code_system


def test_rewrite_claude_body_list_system_prepends_block():
    cfg = ClaudeConfig()
    body = json.dumps({"system": [{"type": "text", "text": "custom"}]}).encode()
    out = json.loads(rewrite_claude_body(body, cfg))
    assert out["system"][0]["text"] == cfg.claude_code_system
    assert out["system"][1]["text"] == "custom"


def test_rewrite_claude_body_already_leads_is_untouched():
    cfg = ClaudeConfig()
    sys = cfg.claude_code_system + "\n\nmore"
    body = json.dumps({"system": sys}).encode()
    out = json.loads(rewrite_claude_body(body, cfg))
    assert out["system"] == sys


def test_rewrite_claude_body_disabled():
    cfg = ClaudeConfig(spoof_system=False)
    body = json.dumps({"messages": []}).encode()
    assert rewrite_claude_body(body, cfg) == body


def test_rewrite_claude_body_non_json_passthrough():
    cfg = ClaudeConfig()
    assert rewrite_claude_body(b"not json", cfg) == b"not json"


# --------------------------------------------------------------------------- #
# login manager
# --------------------------------------------------------------------------- #
def _app_with_mock_claude(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": "acc", "refresh_token": "ref",
                                         "expires_in": 3600})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = GatewayConfig()
    claude = ClaudeOAuth(cfg.claude, _store(tmp_path, "claude.json"), client=client)
    chatgpt = ChatGPTOAuth(cfg.chatgpt, _store(tmp_path, "cg.json"))
    return GatewayApp(cfg, claude=claude, chatgpt=chatgpt,
                      http_client=httpx.Client(transport=httpx.MockTransport(
                          lambda r: httpx.Response(200, text="ok"))))


def test_login_manager_claude_start_complete(tmp_path):
    app = _app_with_mock_claude(tmp_path)
    mgr = app.logins
    started = mgr.start_claude()
    assert "authorize_url" in started and "login_id" in started
    state = mgr._sessions[started["login_id"]]["state"]
    res = mgr.complete_claude(started["login_id"], f"the-code#{state}")
    assert res["ok"] is True
    assert app.claude.is_authenticated()


def test_login_manager_claude_state_mismatch_rejected(tmp_path):
    app = _app_with_mock_claude(tmp_path)
    mgr = app.logins
    started = mgr.start_claude()
    with pytest.raises(OAuthError) as ei:
        mgr.complete_claude(started["login_id"], "the-code#WRONGSTATE")
    assert ei.value.code == "state_mismatch"


def test_login_manager_unknown_session(tmp_path):
    app = _app_with_mock_claude(tmp_path)
    with pytest.raises(OAuthError):
        app.logins.complete_claude("nope", "code#state")


# --------------------------------------------------------------------------- #
# status shape
# --------------------------------------------------------------------------- #
def test_status_reports_endpoints_and_unauthenticated(tmp_path):
    app = _app_with_mock_claude(tmp_path)
    st = app.status()
    assert st["endpoints"]["claude"]["format"] == "anthropic"
    assert st["endpoints"]["chatgpt"]["format"] == "openai-responses"
    assert st["providers"]["claude"]["authenticated"] is False
    assert "claude" in st["models"] and "chatgpt" in st["models"]
