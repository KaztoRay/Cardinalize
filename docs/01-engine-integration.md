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
| CyberStrike | AGPL-3.0 | Bun | A/B | ⏳ SDK/MCP integration pending |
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

### CyberStrike — ⏳ pending
Ships as an interactive opentui **TUI** (`packages/cyberstrike`) with no headless/JSON
CLI. The programmatic path is its **JS SDK** (`engines/CyberStrike/packages/sdk/js`)
or its **MCP servers**, both needing `bun install` (Bun 1.4.4 is installed) and SDK
wiring. Its 3-gate verification output maps cleanly onto Cardinalize `GateResult`s —
a good fit once the SDK bridge is built.

### strix / pentagi / ARTEX — ⛔ blocked on this host
All need Docker to run (strix sandbox; pentagi & ARTEX compose stacks). This host
reports `HypervisorPresent=False` — hardware virtualization is not exposed, so Docker
Desktop cannot run. Unblock by enabling nested virtualization on the hypervisor, or
run these on a build machine with Docker. ARTEX could alternatively be built as a Go
binary (+Postgres) without Docker if a Go toolchain is added.
