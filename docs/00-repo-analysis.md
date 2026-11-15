# Cardinalize — 기반 레포 분석 (1차)

> 작성일: 2026-11-15 · 목적: 상용/권한보유 펜테스트용 레드팀 오케스트레이션 툴 설계
> 분석 방식: 로컬에 git/docker/toolchain이 없어 GitHub 원격 분석으로 수행 (README·파일트리 레벨)

## 1. 레포 요약

| # | 레포 | 언어/스택 | 핵심 성격 | 라이선스 |
|---|------|-----------|-----------|----------|
| 1 | GreyDGL/PentestGPT | Python (uv) | LLM 추론 체인 + 자율 CTF/펜테스트 파이프라인 | **MIT** |
| 2 | vxcontrol/pentagi | Go 백엔드 + React/GraphQL | 완전 자율 멀티에이전트 시스템, 관측성(Langfuse) | **MIT** (+ EULA.md 확인 필요) |
| 3 | usestrix/strix | Python + Docker 샌드박스 | "Graph of Agents", 동적 exploit 실행·검증 | **Apache-2.0** |
| 4 | KaztoRay/artex-global | Go + Next.js (embed) | dual-graph(자산/탐색), planner/worker, 방어연계 | **AGPL-3.0** + 추가 사용제한 |
| 5 | KaztoRay/artex-ko-plus | Go + Next.js (embed) | #4의 **상위집합** (closedloop/hunting/investigation 등 추가) | **AGPL-3.0** |
| 6 | CyberStrikeus/CyberStrike | TypeScript/Bun 모노레포 | CLI+Web, Bolt/Vortex/HackBrowser, 7600+ 방법론 skill | **AGPL-3.0-only** (상용 라이선스 별매) |

> **중요:** #4 artex-global 과 #5 artex-ko-plus 는 둘 다 `Autumn-27/ARTEX`의 포크로, **사실상 같은 코드베이스**입니다. ko-plus가 기능 상위집합(closedloop, defenseeval, hunting, investigation, lab, offensivereview, ollamaendpoint, securitysource 디렉터리 추가)이므로 **ARTEX는 ko-plus 하나로 취급**합니다. → 실질 통합 대상은 **5개가 아니라 4개 프로젝트**.

## 2. 프로젝트별 상세

### PentestGPT (MIT)
- 2개 모드: `pentestgpt_agent`(자율 파이프라인, Claude Code/Codex CLI 구동) + `pentestgpt_legacy`(인터랙티브, reasoning/generation/parsing 3-LLM 세션 + Pentesting Task Tree).
- 멀티 프로바이더(OpenAI/Anthropic/Gemini/DeepSeek/xAI/Qwen/Moonshot/Ollama) 공식 SDK.
- 단계형 파이프라인: recon → exploit → walkthrough(CTF) / asset → vuln → report(pentest). 세션 저장/재개.
- **Cardinalize가 가져올 강점:** LLM 추론 체인 설계(task tree), 단계형 상태 전이.

### Pentagi (MIT)
- Go 백엔드 + React/GraphQL 프론트. Docker compose 스택(base/graphiti/langfuse/observability/e2e).
- `multi-agent-system`, `autonomous-agents` 태그. 관측성(Langfuse) 내장.
- **강점:** 프로덕션급 멀티에이전트 오케스트레이션 + 관측성/트레이싱 인프라.

### strix (Apache-2.0)
- Python CLI, Docker 샌드박스 내 실행. 툴킷: Caido HTTP 프록시, 브라우저 자동화, shell, Python exploit 런타임.
- "Graph of Agents": recon/exploit/post-exploit 전문 에이전트 병렬 실행·발견 공유·취약점 체이닝.
- 소스/URL/OpenAPI·Postman 입력, CI/CD 헤드리스 모드(발견 시 non-zero exit), LiteLLM 라우팅.
- README 경고: **소유 또는 명시적 서면 허가 대상에만 실행**.
- **강점:** 안전한 샌드박스 실행 모델, exploit 검증(PoC) 루프, CI 통합.

### ARTEX (ko-plus, AGPL-3.0)
- Go 단일 바이너리에 Next.js 프론트 `go:embed`, PostgreSQL 백엔드.
- **dual-graph**: 태스크 공유 asset graph + 태스크별 exploration graph(goal/intent/fact/finding), anchor로 연결.
- 역할: planner / worker / reporter / main(휴먼 대화). planner는 그래프 변경 시 깨어나 새 세션 시작.
- **안전장치 내장**: recording proxy, **tool approval gate**(승인 게이트), scope 제한, 방어연계(Sigma/Suricata rule, ATT&CK Navigator layer, IOC, host triage).
- ko-plus 추가: closed-loop 평가(baseline vs post-fix), defense validation, breach investigation, autonomous threat hunting(Research→Scenario→Hunting→Verification), Splunk read-only, threat trend 수집.
- **강점:** scope 강제 + 승인 게이트 + 감사증적 + 공방 연계 → **상용 펜테스트에 가장 근접한 안전 설계**. 단, 라이선스가 걸림돌.

### CyberStrike (AGPL-3.0-only, 상용 별매)
- TypeScript/Bun Turborepo. 컴포넌트: CLI, Web UI, **Bolt**(원격 서버 툴 실행), **Vortex**(HTTP 트래픽 엔진), **HackBrowser**(내장 브라우저), MCP 서버.
- 에이전트: cyberstrike(full) / wstg-agent(OWASP WSTG 오케스트레이터 + 12 서브에이전트) / general / explore(read-only).
- 7,600+ 방법론 문서를 skill로 로드. **3-gate 검증 프로토콜**(baseline/attack/response-diff). CWE 매핑 리포트.
- **강점:** OWASP WSTG 방법론 커버리지, 3-gate 검증, 방대한 skill 라이브러리.

## 3. 🚩 블로커 1 — 라이선스 (상용 서비스에 직접 충돌)

통합 대상 4개 중 **3개가 copyleft**입니다:

- **MIT**(PentestGPT): 사실상 제약 없음. 흡수·상용화 자유.
- **Apache-2.0**(strix): 상용화 자유(특허 조항·NOTICE 유지만). AGPL에 흡수 가능.
- **AGPL-3.0**(ARTEX, CyberStrike): **네트워크 copyleft**. AGPL 코드를 포함한 결합저작물을 **네트워크 서비스로 제공하면, 서비스 이용자 전원에게 전체 결합물의 소스를 AGPL로 공개**해야 함. ARTEX는 추가 사용제한까지 얹혀 있고, CyberStrike는 아예 **상용 라이선스를 별도 판매**(contact@cyberstrike.io) — 즉 저자들이 상용 사용은 유료 라이선스로 분리하길 의도.

### 상용 펜테스트 서비스 기준, 세 갈래 중 선택이 필요합니다

- **(A) Cardinalize 전체를 AGPL-3.0 오픈소스로 공개** — 4개 모두 통합 가능. 단 전체 소스 공개 의무, ARTEX 추가 제한 준수. 자체 코드도 AGPL이 됨. (가장 단순·합법, 단 "독점 상용 SaaS"는 불가)
- **(B) MIT/Apache 코어만 통합**(PentestGPT + strix + Pentagi) → 독점 상용 가능. ARTEX/CyberStrike는 **AGPL 플러그인으로 분리**(별도 프로세스/네트워크 경계로 호출, 결합저작물화 회피 — 단 AGPL 플러그인 경계는 법적 해석 리스크 있음, 변호사 검토 권장).
- **(C) ARTEX·CyberStrike 저자에게 상용 라이선스 취득** 후 전체 독점 통합.

> 이건 제가 임의로 못 정합니다. 상용 서비스의 합법성이 걸린 **사업/법률 결정**이라 선택을 받아야 다음 단계 설계가 갈립니다.

## 4. 🚩 블로커 2 — 기술스택 이질성

| 프로젝트 | 언어 | 런타임 |
|----------|------|--------|
| PentestGPT | Python | uv |
| strix | Python | Docker 샌드박스 |
| Pentagi | Go + React | Docker compose |
| ARTEX | Go + Next.js | 단일 바이너리 |
| CyberStrike | TypeScript | Bun |

→ **"5개 레포를 클론해 코드를 그대로 머지"는 기술적으로 불가능.** Python·Go·TypeScript 3개 언어가 섞여 있어 소스 레벨 병합이 성립하지 않습니다. 현실적 통합은 **Cardinalize 오케스트레이션 코어가 각 엔진을 어댑터로 감싸 호출**하는 구조입니다(= 공통 아키텍처 재구성, 1차 질문 때 선택하신 방향과 일치).

## 5. 🚩 블로커 3 — 로컬 환경

이 머신에는 **git / python / node / go / docker / winget / choco 전부 없음**. 분석·설계·코드 작성은 가능하나, **클론·빌드·실행·테스트는 불가**. 실제 조립·검증하려면 최소 git + Docker(권장) 또는 각 런타임 설치가 필요합니다.

## 6. 제안하는 통합 아키텍처 (방향 결정 후 확정)

```
                    ┌─────────────────────────────────────┐
                    │         Cardinalize Core            │
                    │  (오케스트레이션 + 안전 레이어)      │
                    ├─────────────────────────────────────┤
  authz/scope ───►  │  ① Authorization & Scope Guard      │  ◄─ ARTEX guard/intercept 차용
  (서면허가 증빙)    │     - 대상 scope 파일 강제          │
                    │     - exploit 전 human-in-the-loop   │
                    │     - 전체 감사 로그(감사증적)       │
                    ├─────────────────────────────────────┤
                    │  ② Planner / Reasoning Layer         │  ◄─ PentestGPT task-tree + ARTEX planner
                    │     recon→vuln→path→exploit→verify   │
                    ├─────────────────────────────────────┤
                    │  ③ Agent Graph / Dispatcher          │  ◄─ strix Graph-of-Agents + Pentagi orchestration
                    ├─────────────────────────────────────┤
                    │  ④ Engine Adapters (언어 무관)        │
                    │   ┌────────┬────────┬────────┬──────┐│
                    │   │strix   │ARTEX   │Cyber   │Pentagi││
                    │   │(py)    │(go)    │Strike  │(go)   ││  ← 각 엔진은 자기 언어로 그대로,
                    │   └────────┴────────┴────────┴──────┘│     REST/gRPC/CLI 어댑터로 래핑
                    ├─────────────────────────────────────┤
                    │  ⑤ Observability (Langfuse) + Report  │  ◄─ Pentagi 관측성 + CyberStrike CWE 리포트
                    └─────────────────────────────────────┘
```

핵심 원칙:
- **안전 레이어(①)는 우회 불가능한 1급 기능** — 모든 exploit 액션은 scope 검증 + 승인 게이트 + 로깅을 통과. 상용/클라이언트 engagement 필수.
- 각 엔진은 **네이티브 언어 유지**, Cardinalize는 어댑터로 통합(블로커 2 해결). 이 경계는 블로커 1 (B)안의 AGPL 분리 전략과도 맞아떨어짐.
- 통합 "모든 기능 살리기"는 **기능 커버리지 보존**으로 해석(각 엔진의 고유 기능을 어댑터로 노출), 소스 머지가 아님.
```
