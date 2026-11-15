# Engine integration status

> Updated 2026-11-15. How each upstream engine is (or isn't) wired into Cardinalize,
> and why. Grounded in reading the actual cloned source under `engines/`.

## Two integration models

A hard constraint shapes every adapter: **Cardinalize's safety guard must gate every
target-touching action, and its verifier must grade every finding.** That rules out
"shell out and let the engine run autonomously," because these engines own their own
execution loops (PentestGPT's agent even runs a full-access sandbox) and would act
outside the guard. So each engine is integrated under one of:

- **Model A — capability/reasoning source (preferred).** Drive the engine in-process
  for reasoning/tools that do NOT themselves hit the target; every target action is
  emitted back to Cardinalize to gate. Keeps full safety + verification ownership.
- **Model B — supervised sandbox (pragmatic).** Launch the engine only against a
  guard-approved in-scope target, capture its output, and re-run every reported
  finding through Cardinalize's verifier before it counts. Enforces scope at the
  input boundary and anti-hallucination at the output boundary, but does not gate
  each individual sub-action. Acceptable when the whole target is authorized.

## Per-engine status

| Engine | License | Runtime need | Model | Status |
|--------|---------|--------------|-------|--------|
| **PentestGPT** | MIT | Python + API key | A | ✅ **Wired** as a reasoning source |
| **CyberStrike** | AGPL-3.0 | Bun (+LLM key to run agent) | B | ✅ **Wired** via headless-server HTTP bridge (live-validated) |
| **strix** | Apache-2.0 | **Docker** | B | ✅ **Wired** (CLI/SARIF, grounded; runs on the Kali Docker host) |
| **pentagi** | MIT | **Docker** | B | ✅ **Wired** (GraphQL, grounded; runs on the Kali Docker host) |
| **ARTEX** | AGPL-3.0 | Go + Postgres (Docker) | A/B | ✅ **Wired** (REST, grounded; also the GUI shell — see docs/02) |

### PentestGPT — ✅ wired (reasoning source, Model A)
`cardinalize/engines/pentestgpt_adapter.py` drives PentestGPT-legacy's `pentestGPT`
class and calls `reasoning_handler` — a **non-interactive** method that updates the
Pentesting Task Tree and proposes next steps **without sending any packets**. Its
reasoning is captured as planning evidence; it asserts no findings (so nothing skips
the verifier). The reasoner is dependency-injected, so the adapter imports and unit-
tests without PentestGPT installed or any API key (`tests/test_pentestgpt_adapter.py`).

**Live use:** `pip install -e engines/PentestGPT` + an LLM key (e.g. `ANTHROPIC_API_KEY`).
PentestGPT requires Python ≥ 3.12 (we run 3.12.8).

### CyberStrike — ✅ wired (headless server, Model B)
CyberStrike (an opencode fork) ships a headless HTTP server via `cyberstrike serve`.
Cardinalize drives it directly over HTTP from Python — no TS/Bun bridge needed:
`cardinalize/engines/cyberstrike_server.py` manages the `bun ... serve` subprocess and
calls its REST API; `cyberstrike_adapter.py` runs the Model-B flow.

**Live-validated on this host** (server actually started and answered):
- `bun install` succeeded; `cyberstrike serve` boots (needs `CYBERSTRIKE_SERVER_PASSWORD`,
  `NODE_ENV=production`, `--conditions=browser`), migrates its sqlite (incl. a rich
  vulnerability schema), and listens on `127.0.0.1:4096`.
- Confirmed endpoints: `GET /global/health`, `GET /agent` (31 agents incl. `cyberstrike`,
  `wstg-agent` + 12 WSTG sub-agents + RE agents), `GET /config/providers`,
  `POST /session` (creates `ses_...`), `POST /session/{id}/prompt`, `GET /session/{id}/message`.
- The Python bridge was exercised live against the running server (health/agents/session).

**Still needs for a full vuln run:** a configured LLM provider (API key) on the server —
`POST .../prompt` requires `{model:{providerID,modelID}, agent, parts}`. Without a provider
the adapter degrades (`EngineNotWired`). The exact shape of the agent's vulnerability
output (parsed in `_extract_hypotheses`) is finalized from one live run; every extracted
item is `UNVERIFIED` and must pass Cardinalize's verifier before it is reportable.

Run the server manually:
```bash
cd engines/CyberStrike
NODE_ENV=production CYBERSTRIKE_SERVER_PASSWORD=... \
  bun run --cwd packages/cyberstrike --conditions=browser src/index.ts serve --port 4096
```

### strix — ✅ wired (Model B, Docker sandbox)
`cardinalize/engines/strix_adapter.py` + `strix_runner.py` drive the `strix` CLI
(`strix --target <t> --non-interactive`). Grounded in usestrix/strix v1.7.1: runs in a
fresh working dir and reads back `strix_runs/<run>/vulnerabilities.json`
(`id,title,description,severity,cvss,cwe,cve,evidence`) plus the `findings.sarif`
sidecar. Every item becomes an **UNVERIFIED** hypothesis; strix's `evidence` string is
attached as a `POC_RESULT` artifact. The runner executes locally (strix on PATH) **or**
on a remote Docker host over SSH (`STRIX_SSH=user@host`), so the core can run off the
Docker host. Needs Docker + `STRIX_LLM` + a provider key at run time.

### pentagi — ✅ wired (Model B, GraphQL)
`cardinalize/engines/pentagi_adapter.py` + `pentagi_client.py` drive Pentagi's GraphQL
API. Grounded in vxcontrol/pentagi: `POST {base}/api/v1/auth/login` → JWT; `createFlow(
modelProvider, input)` → poll `flow(id)`/`tasks(id)` to a terminal `StatusType`
(`finished|failed`). Pentagi emits a narrative task tree (`Task.result`), so each
completed task's result is surfaced as one UNVERIFIED hypothesis + a NOTE evidence
artifact. Config: `PENTAGI_URL`, `PENTAGI_API_TOKEN` or `PENTAGI_EMAIL`/`PENTAGI_PASSWORD`,
`PENTAGI_PROVIDER`.

### ARTEX — ✅ wired (Model A/B, REST) — also the GUI shell
`cardinalize/engines/artex_adapter.py` + `artex_client.py` drive ARTEX's REST API.
Grounded in KaztoRay/artex-ko-plus: `POST /api/auth/login {username,password}` → JWT;
`POST /api/tasks {description,goal,name}`; pins the admitted target into ARTEX's own
scope guard (`POST /api/tasks/{id}/scope`); `POST /api/tasks/{id}/control {action:start}`;
imports `GET /api/exploration/findings` (`id,name,severity,status,summary,evidence`).
ARTEX's self-grading is **not** trusted — every finding is imported UNVERIFIED and
re-verified; its defensive artifacts (`/defense`: Sigma/Suricata/ATT&CK) are captured as
evidence. Config: `ARTEX_API_URL`, `ARTEX_TOKEN` or `ARTEX_PASSWORD`. ARTEX is also the
Cardinalize GUI shell (Go binary + embedded Next.js), rebranded Cardinalize.

### Running the Docker-dependent engines
strix, pentagi and ARTEX need Docker. The local macOS host has no hardware
virtualization, so they run on a dedicated **Kali Linux Docker host** (reached over
SSH); the Cardinalize core connects to them via the env vars above (or `STRIX_SSH` for
strix). All adapters ship with dependency-injected clients and unit tests, so they build
and test without any engine, Docker or API key present.
