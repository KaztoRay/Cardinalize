"""Gateway + subscription-OAuth configuration.

Every provider endpoint and client id is overridable through an environment
variable, because the subscription-login constants are *unofficial*: ChatGPT uses
OpenAI's own Codex CLI OAuth client (mirrored from strix, which already ships it),
and Claude uses Claude Code's reverse-engineered public OAuth client. Neither is a
documented, supported integration — Anthropic and OpenAI can change the client ids,
scopes or endpoints at any time, and automating a consumer subscription may violate
each vendor's terms of service. The user opts into this path knowingly; keeping the
constants in env-overridable config means a breakage is a config change, not a code
change, and lets a deployment fall back to ordinary API keys.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(key: str, default: str) -> str:
    v = os.getenv(key)
    return v if v else default


# --------------------------------------------------------------------------- #
# ChatGPT (OpenAI Codex) — mirrored from strix.config.codex. These are OpenAI's
# own Codex CLI OAuth values; the ChatGPT backend only accepts that client. The
# token file is shared with strix so a single `strix auth login chatgpt` (or the
# gateway's own login) authenticates both.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ChatGPTConfig:
    client_id: str = field(default_factory=lambda: _env("CARDINALIZE_CHATGPT_CLIENT_ID",
                                                        "app_EMoamEEZ73f0CkXaXp7hrann"))
    authorize_url: str = field(default_factory=lambda: _env("CARDINALIZE_CHATGPT_AUTHORIZE_URL",
                                                            "https://auth.openai.com/oauth/authorize"))
    token_url: str = field(default_factory=lambda: _env("CARDINALIZE_CHATGPT_TOKEN_URL",
                                                        "https://auth.openai.com/oauth/token"))
    callback_host: str = "localhost"
    callback_port: int = field(default_factory=lambda: int(_env("CARDINALIZE_CHATGPT_CALLBACK_PORT", "1455")))
    callback_path: str = "/auth/callback"
    scope: str = "openid profile email offline_access"
    # Inference backend (OpenAI Responses API dialect) + required request markers.
    backend_url: str = field(default_factory=lambda: _env("CARDINALIZE_CHATGPT_BACKEND_URL",
                                                          "https://chatgpt.com/backend-api/codex"))
    originator: str = "codex_cli_rs"
    # Shared with strix (strix.config.codex.AUTH_PATH).
    token_file: Path = field(default_factory=lambda: Path(
        _env("CARDINALIZE_CHATGPT_TOKEN_FILE", str(Path.home() / ".strix" / "subscription-auth.json"))))
    account_claim: str = "https://api.openai.com/auth"

    @property
    def redirect_uri(self) -> str:
        return f"http://{self.callback_host}:{self.callback_port}{self.callback_path}"


# --------------------------------------------------------------------------- #
# Claude (Anthropic) — Claude Code's reverse-engineered public OAuth client.
# Sources are community reverse-engineering of the Claude Code CLI, NOT official
# Anthropic documentation; verify against the current CLI before relying on them.
# Default redirect is Anthropic's hosted callback page, which shows the user a
# `code#state` string to paste back (no localhost redirect is registered for this
# client), so the Claude login is a manual-paste flow.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ClaudeConfig:
    client_id: str = field(default_factory=lambda: _env("CARDINALIZE_CLAUDE_CLIENT_ID",
                                                        "9d1c250a-e61b-44d9-88ed-5944d1962f5e"))
    authorize_url: str = field(default_factory=lambda: _env("CARDINALIZE_CLAUDE_AUTHORIZE_URL",
                                                            "https://claude.ai/oauth/authorize"))
    token_url: str = field(default_factory=lambda: _env("CARDINALIZE_CLAUDE_TOKEN_URL",
                                                        "https://platform.claude.com/v1/oauth/token"))
    redirect_uri: str = field(default_factory=lambda: _env("CARDINALIZE_CLAUDE_REDIRECT_URI",
                                                          "https://platform.claude.com/oauth/code/callback"))
    scope: str = field(default_factory=lambda: _env("CARDINALIZE_CLAUDE_SCOPE",
                                                   "org:create_api_key user:profile user:inference"))
    # Inference backend (Anthropic Messages API). OAuth bearer, not x-api-key.
    backend_url: str = field(default_factory=lambda: _env("CARDINALIZE_CLAUDE_BACKEND_URL",
                                                         "https://api.anthropic.com"))
    oauth_beta: str = field(default_factory=lambda: _env("CARDINALIZE_CLAUDE_OAUTH_BETA",
                                                       "oauth-2025-04-20"))
    anthropic_version: str = "2023-06-01"
    token_file: Path = field(default_factory=lambda: Path(
        _env("CARDINALIZE_CLAUDE_TOKEN_FILE", str(Path.home() / ".cardinalize" / "subscription-auth.json"))))
    # The Anthropic API rejects OAuth-bearer traffic unless the system prompt
    # identifies as Claude Code (community finding). The proxy ensures this line
    # leads the system prompt; set CARDINALIZE_CLAUDE_OAUTH_SPOOF_SYSTEM=0 to skip.
    claude_code_system: str = "You are Claude Code, Anthropic's official CLI for Claude."
    spoof_system: bool = field(default_factory=lambda: _env("CARDINALIZE_CLAUDE_OAUTH_SPOOF_SYSTEM", "1") != "0")


@dataclass(frozen=True)
class GatewayConfig:
    host: str = field(default_factory=lambda: _env("CARDINALIZE_GATEWAY_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(_env("CARDINALIZE_GATEWAY_PORT", "8799")))
    # Mount points (what engines set as BaseURL):
    #   Anthropic format  -> http://host:port/claude      (POST .../v1/messages)
    #   OpenAI-responses  -> http://host:port/chatgpt     (POST .../responses)
    claude_mount: str = "/claude"
    chatgpt_mount: str = "/chatgpt"
    request_timeout_s: float = field(default_factory=lambda: float(_env("CARDINALIZE_GATEWAY_TIMEOUT", "600")))
    chatgpt: ChatGPTConfig = field(default_factory=ChatGPTConfig)
    claude: ClaudeConfig = field(default_factory=ClaudeConfig)

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def claude_base_url(self) -> str:
        return f"{self.base_url}{self.claude_mount}"

    @property
    def chatgpt_base_url(self) -> str:
        return f"{self.base_url}{self.chatgpt_mount}"
