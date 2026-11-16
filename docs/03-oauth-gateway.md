# 03 — Subscription OAuth gateway

`cardinalize/gateway/` lets the engines run inference on a **Claude.ai** or
**ChatGPT** *subscription* — signed in through the browser — instead of a metered
per-token API key. It is a local, header-injecting reverse proxy: engines point
their LLM `BaseURL` at the gateway with a throwaway key, and the gateway swaps in
the OAuth bearer and forwards upstream.

## Why a proxy and not a translator

The three codebases already speak the native wire formats:

| Engine / layer | LLM client | Wire format |
|---|---|---|
| ARTEX (norma `llm`) | `FormatAnthropic` / `FormatOpenAIResponses` | Anthropic Messages / OpenAI Responses |
| Cardinalize core | LiteLLM `anthropic/…` | Anthropic Messages |
| pentagi | provider configs w/ `base_url` | Anthropic / OpenAI |

So the gateway needs **no format translation** — only auth injection:

```
POST /claude/v1/messages   ->  https://api.anthropic.com/v1/messages
    drop x-api-key; set Authorization: Bearer <claude oauth>,
    anthropic-beta: oauth-2025-04-20; ensure the system prompt leads with the
    Claude Code identity (the OAuth backend requires it).

POST /chatgpt/responses     ->  https://chatgpt.com/backend-api/codex/responses
    set Authorization: Bearer <chatgpt oauth>, chatgpt-account-id,
    originator: codex_cli_rs, OpenAI-Beta: responses=experimental.
```

Responses stream through unbuffered (chunked transfer), so SSE works.

## Grounding (anti-hallucination)

* **ChatGPT** reuses the exact OAuth constants and token file from
  `strix/strix/config/codex.py` (OpenAI's own Codex CLI client). One
  `strix auth login chatgpt` **or** `python -m cardinalize.gateway login chatgpt`
  authenticates both strix-native runs and the gateway (shared
  `~/.strix/subscription-auth.json`).
* **Claude** uses Claude Code's public OAuth client, from community
  reverse-engineering of the Claude Code CLI (there is no Anthropic OAuth code in
  any of the seven source engines to copy). Every endpoint/client id is
  env-overridable so a change is a config edit, not a code change.

## ⚠️ Terms-of-service caveat

Driving a **consumer** ChatGPT/Claude subscription from automation is **not an
officially supported integration**, and may violate each vendor's terms of
service. The reverse-engineered Claude constants can change without notice. This
path is opt-in; API-key auth remains fully supported and is the safe default for
anything contractual. The gateway never *decides* a finding — it only mints and
injects access tokens; Cardinalize's deterministic verifier is unchanged.

## Usage

```bash
# 1. start the proxy (defaults to 127.0.0.1:8799)
python -m cardinalize.gateway serve

# 2. sign in (browser)
python -m cardinalize.gateway login claude      # paste code#state
python -m cardinalize.gateway login chatgpt     # auto localhost callback
python -m cardinalize.gateway status
python -m cardinalize.gateway logout claude
```

Point an engine at the gateway:

| Engine | BaseURL | Format | Key |
|---|---|---|---|
| ARTEX / norma | `http://127.0.0.1:8799/claude` | `anthropic` | any placeholder |
| ARTEX / norma | `http://127.0.0.1:8799/chatgpt` | `openai-responses` | any placeholder |
| Cardinalize core | `RoleModelMap.via_claude_subscription("http://127.0.0.1:8799/claude")` | — | auto placeholder |

## HTTP control API (for the GUI)

```
GET  /gateway/status                      full state + endpoints + models
GET  /gateway/models                      selectable models per provider
POST /gateway/login/claude/start          -> { login_id, authorize_url }
POST /gateway/login/claude/complete       { login_id, code }  (code#state)
POST /gateway/login/chatgpt/start         -> { login_id, authorize_url, auto_callback }
GET  /gateway/login/chatgpt/poll?login_id= -> { status: pending|done }
POST /gateway/login/chatgpt/complete      { login_id, code|redirect }  (manual)
POST /gateway/logout/claude | /gateway/logout/chatgpt
```

## Environment overrides

`CARDINALIZE_GATEWAY_HOST/PORT`, `CARDINALIZE_CLAUDE_*` (client id, authorize/token
URL, redirect, scope, backend URL, oauth beta, token file,
`CARDINALIZE_CLAUDE_OAUTH_SPOOF_SYSTEM=0` to disable the identity preamble),
`CARDINALIZE_CHATGPT_*` (client id, URLs, callback port, backend URL, token file),
and `CARDINALIZE_CLAUDE_MODELS` / `CARDINALIZE_CHATGPT_MODELS` (comma lists for the
GUI dropdown).

## Tests

`tests/test_gateway.py` (24 tests) covers PKCE/redirect parsing, the token store
(0600 perms, atomic replace, delete), both OAuth flows and auto-refresh (httpx
`MockTransport`, no network), every header/body transform, and the login manager
(start → complete, state-mismatch rejection).
