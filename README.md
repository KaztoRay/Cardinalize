# Cardinalize

> Autonomous AI red-team orchestration core for **authorized** penetration testing,
> red-team engagements, and bug bounty — built around a non-bypassable safety layer
> and an evidence-grounded verification layer that minimizes hallucinated / false-positive findings.

**License:** AGPL-3.0-or-later (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

---

## ⚠️ Authorized use only

Cardinalize actively tests the targets it is pointed at. Run it **only** against systems you
own or for which you hold **explicit written authorization** (a signed engagement, your own
infrastructure, a lab, or a target that is **in scope** of a bug bounty program whose rules you
follow). The safety layer enforces this at runtime, but **you** remain responsible for
authorization. Testing out-of-scope or unauthorized systems may be illegal.

---

## Why Cardinalize

LLM-driven pentest tools are powerful but two failure modes make them unusable in real,
paid engagements and in bug bounty:

1. **They act outside scope.** An autonomous agent that wanders off the authorized target set is
   a legal and reputational liability.
2. **They hallucinate vulnerabilities.** Unverified, LLM-asserted findings waste triage time and,
   on bug bounty platforms, get your account penalized.

Cardinalize treats both as first-class, non-optional subsystems rather than afterthoughts.

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                          Cardinalize Core (Python)                     │
├──────────────────────────────────────────────────────────────────────┤
│ ① SAFETY  (non-bypassable — every offensive action passes through)     │
│    scope guard · authorization record · approval gate · audit log      │
├──────────────────────────────────────────────────────────────────────┤
│ ② PLANNER / REASONING   LLM proposes HYPOTHESES only (never verdicts)   │
│    recon → vuln-hypothesis → attack-path → exploit → verify            │
├──────────────────────────────────────────────────────────────────────┤
│ ③ AGENT GRAPH / DISPATCHER   parallel specialized agents, shared state │
├──────────────────────────────────────────────────────────────────────┤
│ ④ ENGINE ADAPTERS  (language-agnostic, each engine stays native)       │
│    strix(py) · pentestgpt(py) · pentagi(go/gql) · artex(go) · cyber(ts)│
├──────────────────────────────────────────────────────────────────────┤
│ ⑤ VERIFICATION & EVIDENCE  (non-bypassable — gates every finding)      │
│    evidence store · multi-gate verifier · adversarial disconfirmation  │
│    · reproducibility · confidence scoring · status grading             │
├──────────────────────────────────────────────────────────────────────┤
│ ⑥ BUG BOUNTY   program scope importer · rule engine · submission format│
├──────────────────────────────────────────────────────────────────────┤
│ ⑦ OBSERVABILITY + REPORTING  Langfuse traces · CONFIRMED-only reports   │
└──────────────────────────────────────────────────────────────────────┘
```

### ① Safety layer (non-bypassable)
- **Scope guard** — targets are matched against an explicit allowlist (hosts, IPs, CIDRs, URL/
  domain patterns, wildcards) minus an exclusion denylist. Anything not provably in scope is denied.
- **Authorization record** — an engagement must carry a signed authorization (client, authorizer,
  time window, scope reference). Actions are refused outside the valid window.
- **Approval gate** — actions are tiered by risk (`PASSIVE` / `ACTIVE` / `INTRUSIVE` / `EXPLOIT`).
  High-risk tiers require human-in-the-loop approval unless the engagement pre-authorizes the tier.
- **Audit log** — append-only, hash-chained JSONL recording every action, decision, and approval.

### ⑤ Verification & Evidence (anti-hallucination core)
The design principle: **the LLM never decides whether a vulnerability is real — a deterministic
verifier does, against observed data.**
- **Evidence-or-nothing** — no finding exists without a reproducible evidence artifact
  (request/response pair, command output, PoC script + result).
- **Multi-gate verification** — baseline → attack → differential comparison (inspired by
  CyberStrike's 3-gate protocol); a candidate is only `CONFIRMED` when the differential is
  significant and **reproduces N times**.
- **Adversarial disconfirmation** — a separate agent actively tries to *disprove* each candidate.
- **Citation enforcement** — findings must cite existing evidence IDs; a finding that references
  non-existent evidence is rejected as a hallucination.
- **Status grading** — `CONFIRMED` / `PLAUSIBLE` / `UNVERIFIED` / `REFUTED`. Reports surface
  `CONFIRMED` by default; everything else is clearly labeled.

### ⑥ Bug bounty
- Import a program's scope (HackerOne / Bugcrowd / Intigriti / YesWeHack / self-hosted / scope file)
  into a `ScopePolicy` consumed directly by the safety scope guard.
- Enforce program **rules** (prohibited techniques, rate limits, required test accounts) in the
  safety layer.
- Draft platform-shaped submissions (CVSS + CWE + repro steps + PoC) **only from `CONFIRMED`
  findings**.

## Integrated engines

| Engine | License | Contributes |
|--------|---------|-------------|
| [PentestGPT](https://github.com/GreyDGL/PentestGPT) | MIT | LLM task-tree reasoning, staged pipeline |
| [strix](https://github.com/usestrix/strix) | Apache-2.0 | Docker agent sandbox, exploit PoC validation |
| [Pentagi](https://github.com/vxcontrol/pentagi) | MIT | Multi-agent orchestration, Langfuse observability |
| [ARTEX](https://github.com/KaztoRay/artex-ko-plus) | AGPL-3.0 (+restrictions) | scope guard, approval gate, defensive linkage |
| [CyberStrike](https://github.com/CyberStrikeus/CyberStrike) | AGPL-3.0 | OWASP WSTG agents, 3-gate verification |

See [docs/00-repo-analysis.md](docs/00-repo-analysis.md) for the full analysis and the license decision.

## Status

Early scaffold. The safety and verification layers are the implemented core; engine adapters
define contracts that the upstream engines (fetched by `scripts/setup-engines`) fulfill.

## Build / run prerequisites

Cardinalize Core needs Python ≥ 3.11. The integrated engines additionally need **git** and
**Docker** (strix sandbox, Pentagi/ARTEX compose stacks), plus **Go** and **Bun/Node** to build
ARTEX/Pentagi and CyberStrike from source.

```bash
# fetch upstream engines into ./engines (git required)
./scripts/setup-engines.sh        # or scripts\setup-engines.ps1 on Windows

# install the core
pip install -e .

# run against an engagement definition (scope + authorization)
cardinalize run --engagement config/engagement.example.yaml
```

> This repository was scaffolded on a host without a toolchain; `pip install` / engine setup must
> be run on a machine with Python, git, and Docker available.
