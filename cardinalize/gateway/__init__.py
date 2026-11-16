"""Cardinalize subscription-OAuth LLM gateway.

A local, header-injecting reverse proxy that lets the engines run inference on a
Claude.ai or ChatGPT *subscription* (browser OAuth login) instead of a metered API
key, without any wire-format translation. See ``config`` for the (unofficial,
ToS-sensitive) nature of subscription automation.
"""

from __future__ import annotations

from .config import ChatGPTConfig, ClaudeConfig, GatewayConfig
from .oauth import ChatGPTOAuth, ClaudeOAuth, OAuthError
from .proxy import GatewayApp, build_handler
from .store import TokenStore

__all__ = [
    "ChatGPTConfig",
    "ChatGPTOAuth",
    "ClaudeConfig",
    "ClaudeOAuth",
    "GatewayApp",
    "GatewayConfig",
    "OAuthError",
    "TokenStore",
    "build_handler",
]
