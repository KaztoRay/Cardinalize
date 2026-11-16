# Cardinalize GUI shell (ARTEX-based)

> Updated 2026-11-15. The Cardinalize **shell + GUI** is an ARTEX fork
> (KaztoRay/artex-ko-plus, AGPL-3.0) vendored under [`shell/artex/`](../shell/artex),
> rebranded to Cardinalize. ARTEX is the closest engine to Cardinalize's own design
> (planner/worker, recording proxy, built-in scope guard + tool-approval gate,
> dual-graph exploration, defensive linkage), so it serves double duty: the GUI shell
> **and** an integrated engine (see [01-engine-integration](01-engine-integration.md)).

## Architecture

- **Shell / GUI**: ARTEX's Go single binary serves a Next.js (static-export) web UI
  embedded via `//go:embed all:webui/dist` (`server/webui_embed.go`, built with the
  `embedui` tag). REST API on `:8787`, recording proxy on `:8788`, PostgreSQL backend.
- **Core (engine fusion)**: the Python `cardinalize/` package orchestrates the other
  engines (strix / pentagi / PentestGPT / CyberStrike) through its adapters, enforcing
  the non-bypassable safety + verification layers. ARTEX is driven as an engine via its
  REST API (`cardinalize/engines/artex_adapter.py`).

## Build (on a host with Node ≥ 20 + Go ≥ 1.26 + Docker)

The runtime Docker image expects a **pre-built** binary, so build in this order:

```bash
cd shell/artex
# 1) frontend static export -> web/out
(cd web && npm install && NEXT_TELEMETRY_DISABLED=1 npm run build:static)
# 2) embed it
rm -rf server/webui/dist && cp -r web/out server/webui/dist
# 3) build the Go binary with the embed tag
CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
```

## Run (Kali Docker host)

```bash
# Postgres (once)
docker run -d --name cardinalize-pg --network cardinalize --restart unless-stopped \
  -e POSTGRES_USER=artex -e POSTGRES_PASSWORD=<pw> -e POSTGRES_DB=artex \
  -p 127.0.0.1:5433:5432 -v cardinalize-pgdata:/var/lib/postgresql/data postgres:16-alpine

# Cardinalize shell (reads ~/.cardinalize/engines.env for ARTEX_PG_DSN + LLM keys)
set -a; . ~/.cardinalize/engines.env; set +a
./dist/amd64/artex -addr :8787 -data ./data -proxy 127.0.0.1:8788
```

On first run it sets up `data/jwt.key` and awaits an initial password via
`POST /api/auth/init {password}` (the `/setup` page). Operator login:
`POST /api/auth/login {username:"CARDINAL", password}` → JWT (Bearer).

## Rebranding ARTEX → Cardinalize

All changes are display-only except the operator username; functional identifiers
(`artex_token` cookie, `ARTEX_PG_DSN`/`ARTEX_*` env, API paths, the Go module path)
are intentionally left as-is.

| What | File(s) | Change |
|------|---------|--------|
| App name / tab title / meta | `web/src/config/app-config.ts` | `AegisLoop`/`ARTEX` → `Cardinalize` |
| Logo (wordmark) | `web/public/logo.png` | cardinal/raven mark (transparent PNG), shown in colour (removed `brightness-0 invert`) |
| i18n display strings | `web/messages/{ko,zh}.json` | `ARTEX` → `Cardinalize` |
| Dashboard/sidebar brand chip | `web/src/app/(main)/dashboard/page.tsx`, `web/src/navigation/sidebar/sidebar-items.ts` | `AegisLoop` → `Cardinalize` |
| **Operator username** | `server/auth.go` (JWT `Subject`, login check), `web/src/app/(auth)/login/page.tsx`, `web/src/lib/auth.ts`, `web/src/hooks/use-current-user.ts` | `ARTEX` → `CARDINAL` |

### Upstream build fix

`server/.../agent/provider.go` (`ConfigFrom`) was missing the closing `}` of the
`if c.Model == ""` block inside `case "orcarouter":`, which broke compilation; the fix
mirrors the sibling `case "ollama-remote":`. Carried in the vendored copy.

## LLM providers

Cardinalize supports **all** providers the engines support. The shell reads keys from
`~/.cardinalize/engines.env` (ANTHROPIC/OPENAI/GEMINI/DEEPSEEK/MISTRAL/XAI/… plus
`STRIX_LLM`, `PENTAGI_PROVIDER`, `ARTEX_LLM_PROVIDER`). Set whichever key(s) you hold;
with none, the engine stays idle (`no LLM provider configured`) but the GUI + REST API
run normally.
