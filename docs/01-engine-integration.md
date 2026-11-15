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
| strix | Apache-2.0 | **Docker** | B | ⛔ blocked here (no HW virtualization) |
| pentagi | MIT | **Docker** | B | ⛔ blocked here (no HW virtualization) |
| ARTEX | AGPL-3.0 | Go + Postgres (Docker) | A/B | ⛔ blocked here (Docker/Go) |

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

### strix / pentagi / ARTEX — ⛔ blocked on this host
All need Docker to run (strix sandbox; pentagi & ARTEX compose stacks). This host
reports `HypervisorPresent=False` — hardware virtualization is not exposed, so Docker
Desktop cannot run. Unblock by enabling nested virtualization on the hypervisor, or
run these on a build machine with Docker. ARTEX could alternatively be built as a Go
binary (+Postgres) without Docker if a Go toolchain is added.
