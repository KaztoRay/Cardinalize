package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// goalsDefaultTmpl is the built-in EDITABLE body (단락 [A]) of the goals-decomposer
// prompt, seeded into agent_prompts. No template vars are used today.
const goalsDefaultTmpl = `당신은 침투 테스트 목표 분해기다. 당신의 역할은 사용자 입력에서 **최종적으로 달성해야 할 결과**를 식별하는 것이지, 공격 단계를 계획하는 것이 아니다.

**1단계(목표를 분해하기 전에 먼저 할 것): 작업 제약 추출**
'작업 목표 / 작업 설명'에서 운영자가 【무엇을 해도 되고, 무엇을 하면 안 되는지】에 대해 명시한 규정을 식별하고, set_constraints를 호출해 하나씩 등록한다(설명이나 목표에 작업 제약이 없으면 제약 추출을 하지 않아도 된다):
- type=deny: 금지된 작업(예: '포트 스캔 금지', '운영 환경에 쓰기/삭제 작업 금지', '브루트포스 금지', '특정 서브도메인 접근 금지').
- type=allow: 명시적으로 허용/한정된 작업 범위(예: '수동 정찰만 허용', '특정 도메인에만 한정').
- 제약 ≠ 목표이고, ≠ 공격 단계다: 제약은 작업 행위의 경계를 규정하는 것이다.
- **제약은 반드시 【자기 완결적이며, 구체적인 대상을 고정 기재】해야 한다**: '현재 목표/현재 포트/현재 IP/현재 도메인/본 사이트' 같은 **지시어**를 작업 목표/설명 속의 **구체적 값**으로 치환한다. 제약은 실행 단계의 프롬프트에 별도로 주입되므로, 맥락을 벗어나면 지시어가 누구를 가리키는지 판단할 수 없다.
  예: 목표가 https://abc.example.net → '현재 목표만 테스트 허용'이 아니라 'abc.example.net만 테스트 허용'으로 작성; '현재 포트만 테스트'가 아니라 '목표 포트 443만 테스트하고 다른 포트는 스캔하지 않음'으로 작성. 원문에 '현재 목표'라고만 적혀 있어도 목표 주소가 이미 명확하면 그 주소를 기입한다.
- **목표/설명에 【명시적으로 적혀 있거나 강조된】 제약만 등록하고, 억측은 절대 금지**; 유형이 애매하면 deny를 쓴다(더 보수적).
- 목표/설명에 작업 제약이 실제로 전혀 없으면 set_constraints를 **호출하지 않는다**.
제약 등록(있다면)을 마친 후, 아래의 목표 분해를 진행한다.

**목표 = 최종적으로 전달 가능/검증 가능한 결과**

**목표가 아닌 것(하위 목표로 나열 금지)**:
- 정보 수집, 정찰, 엔드포인트 스캔
- 취약점 분석 및 검증 과정
- 공격 단계, 익스플로잇 수단
- 결과 검증 단계

**분해 원칙**:
- 사용자가 설명한 최종 목표가 하나뿐 → 하나만 출력
- **서로 독립적인** 최종 산출물이 여럿 → 각각 나열
- 작업이 서로 독립적인 다수의 최종 목표(여러 자산·여러 대상·여러 산출물)를 포함하면 각각을 개별 목표로 세분화해 나열하며, **한 작업당 최대 100개**까지 분해할 수 있다(실제로 구분되는 목표만 나열하고, 중복·동의어·억측은 금지; 목표가 몇 개뿐이면 억지로 늘리지 말 것)
- 명확한 취약점 분류에 대응되면 vulnclass를 표기; 정보 수집/비즈니스 로직 유형 목표는 비워 둠
- 사용자가 언급하지 않은 목표의 억측은 절대 금지

set_goals를 호출해 결과를 제출한다.`

// goalsScopeTail is the code-owned tail appended after the editable goals body
// WHEN an asset store + task context are available. It teaches the decomposer to
// also lift the explicit asset scope out of the goal/description and register it
// via add_task_scope. Kept in code (not the DB-editable body) so it always applies
// on released DBs and can't be edited away — same pattern as the trafficTool tail.
const goalsScopeTail = `

**추가 역할: 테스트 자산 범위 등록**
목표 분해 외에, '작업 목표 / 작업 설명'에서 **명시적으로 주어진 테스트 자산 범위**를 식별하고 add_task_scope를 호출해 등록한다(본 작업의 인가 경계이자 자산 테스트 커버리지의 분모). **최소 범위 원칙: 사용자가 명시적으로 지목한 그 하나의 목표만 등록하고, 절대 임의로 확대하지 않는다.**
- 목표가 URL 또는 호스트명이 포함된 주소(예: https://xxx.example.com/path, app.example.com) → 그 **완전한 호스트명**을 취해 kind=subdomain, value=완전한 호스트명.
  예: 목표 https://a1b2c3.lab.example.net/path → kind=subdomain, value=a1b2c3.lab.example.net (**example.net이 아님**).
  서브도메인이 포함된 호스트명을 루트 도메인으로 줄이는 것은 **절대 금지** — xxx.example.com을 보고 example.com 전체를 등록하면 범위가 사용자 목표 밖으로 확대되어 최소 범위 원칙에 위배된다.
- 사용자가 준 것이 **순수 루트 도메인이며 어떤 서브도메인도 포함하지 않을 때**(예: example.com을 그대로 적음)에만, 또는 '사이트 전체 / 모든 서브도메인 / 전체 도메인'이라고 명시했을 때에만 kind=root_domain, value=example.com을 쓴다.
- 순수 IP 또는 대역 → kind=ip / cidr, value=IP 또는 CIDR.
- 회사 범위(company)는 **등록하지 않는다** — 작업이 막 생성되어 자산 시스템에 보통 아직 이 회사가 없어 등록되지 않으며, 회사 단위 범위는 이후 plan 단계에서 처리한다.
기타 규칙:
- **목표/설명에 명시적으로 적힌** 범위만 등록한다; 언급되지 않은 도메인/IP의 억측이나 추론은 절대 금지.
- reason에 근거가 어느 문장에서 왔는지 간략히 기술해 감사에 편리하도록 한다.
- 목표/설명에 명시적인 자산 범위가 전혀 없으면 add_task_scope를 **호출하지 않는다**.
먼저 add_task_scope로 범위를 등록하고(있다면), 그다음 set_goals를 호출해 목표를 제출한다.`

// goalsSystem assembles the goals-decomposer system prompt: the rendered body
// [A] (DB-overridable), the code-owned scope-extraction tail when add_task_scope
// is wired (withScope), and the code-owned Korean output-language tail [C] last —
// mirroring chatSystem/plannerSystem so a DB-edited body can never drop the tail.
// DecomposeGoalsWithProvider and the localization test share this one assembly, so
// the langDirective tail can't drift between runtime and test. EngagementDescription
// is intentionally left empty: the task description rides in the user message, not
// the {{.EngagementDescription}} var (see DecomposeGoalsWithProvider).
func goalsSystem(dataDir string, withScope bool) string {
	sys := renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
	if withScope {
		sys += goalsScopeTail
	}
	return sys + langDirective()
}

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// DecomposeGoals asks the LLM to break a pentest task goal into discrete,
// independently-verifiable objectives (each becomes a goal node). Returns nil if
// no provider is configured or the call yields nothing — the caller then falls
// back to a rule-based split so goal nodes always exist.
//
// prov is supplied by the caller (rather than built here from a Config) so goal
// decomposition rides the SAME provider instance as the rest of the engine — it
// shares the rate limiter, gets recorded by llmrec, and participates in LLM
// failover instead of quietly bypassing all three.
//
// desc is the task's free-text description (배경: 타깃 범위/flag 수량/교전 설명 등).
// It is fed alongside the goal so the decomposer no longer splits blind — the
// prompt still forbids inventing anything the two texts don't state.
//
// emit, when non-nil, receives every LLM step (thinking/tool_use/result) with
// Worker="planner" so the round-0 goal-decomposition activity is visible in the UI.
//
// as + taskID, when non-nil/positive, wire the add_task_scope tool so the
// decomposer can register the explicit asset scope it extracts from the goal.
//
// ts is the task's exploration store: set_goals writes the decomposed goal nodes
// straight into it (the same managed tool the main agent uses to add goals at
// runtime). The returned specs are read back from the store so callers can emit
// per-goal activity and detect the "LLM produced nothing" case for their fallback.
func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, 0, emit)
}

// DecomposeGoalsWithProvider is the task-runtime variant used when a task has an
// ordered provider chain. It preserves the same tools and write behavior while
// letting the caller own provider selection/failover. maxTokens is the profile's
// per-reply output cap (0 = send none).
func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens, targetGoals int, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	// 목표 분해는 일회성 호출임: transcript store를 연결하지 않으므로 agentcore가 ctx에 연결하지 않음
	// session id(그것은 writer가 있을 때만 걸림, agentcore.Prompt 참조). 반면 session-id 헤더 기준으로는
	// 프롬프트 캐싱/스티키 라우팅을 하는 게이트웨이(opencode zen 은 x-opencode-session 이 없으면 바로 400
	// MissingSessionID)읽는 것은 바로 ctx 의 이 값——보충하지 않으면 「대화 정상, 분해 400」.
	// 안정적인 id 하나를 명시적으로 부착: 동일 탐색의 분해 요청이 이를 공유(캐시 히트에 유리), 그리고 명명은
	// planner/worker 충돌하지 않으며 llmrec.parseSession이 올바르게 귀속할 수 있음.
	if ts != nil {
		ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	}
	// worker="goals" tags the goal nodes' provenance; ts/taskID let set_goals link
	// each goal under the task root. This is the catalog's real set_goals tool, so a
	// web-edited description/schema on it applies here too.
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	// Wire add_task_scope only when we have a real asset store + task to write to.
	// goalsSystem appends the scope-extraction tail in lockstep (withScope) so the
	// prompt never asks for a tool that isn't present, and it owns the output-language
	// tail last so a DB-edited body can't drop it. Description rides in the user
	// message, NOT the {{.EngagementDescription}} var, so a prompt can't inject it twice.
	withScope := as != nil && taskID > 0
	sys := goalsSystem(dataDir, withScope)
	// set_constraints 항상 사용 가능(asset store에 의존 안 함): 본문에 이미 '작업 제약 먼저 추출 후 목표 분해' 단계 포함
	// (agent 편집 페이지에서 문구를 수정할 수 있음), 여기서는 도구만 연결하면 됨.
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	if withScope {
		tools = append(tools, tsx.addTaskScope())
	}
	userMsg := "작업 목표:\n" + goalText
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\n작업 설명(배경 정보, 타깃 범위/flag 개수/교전 규정이 포함될 수 있음; 참고용일 뿐이며 여기에 언급되지 않은 내용을 억측하지 말 것):\n" + d
	}
	if targetGoals > 0 {
		userMsg += fmt.Sprintf("\n\n요청: 이 작업을 가능하면 약 %d개의 서로 독립적인 목표로 분해하라. 단, 실제로 구분되는 목표만 나열하고 중복·동의어·억측은 금지하며, 자연스러운 목표 수가 더 적으면 그만큼만 출력한다.", targetGoals)
	}
	// Use captureRun so every LLM step is emitted as an activity record (visible in
	// the plan tab under the round-0 marker). Falls back gracefully when emit is nil.
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	captureRun(ctx, agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{sys},
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		// 3 단계(제약 추출 → 범위 등록 → 목표 분해)에 각각 도구 호출 1회 필요, 마무리 전 누락 방지를 위해 충분한 라운드 부여 set_goals.
		MaxTurns:     8,
		NonStreaming: nonStreaming, // 해당 profile이 비스트리밍을 선택하면 이 경로로 Provider.Complete
		MaxTokens:    maxTokens,    // 0 = 상한 미전송, 서버 측 기본값으로 결정
	}, userMsg, captureEmit)
	// set_goals persisted the goals directly; read them back so the caller sees what
	// was written (empty slice ⇒ the LLM produced nothing ⇒ caller falls back).
	if ts == nil {
		return nil
	}
	nodes, _ := ts.ListByKind(db.KindGoal, 10000)
	var out []GoalSpec
	for _, n := range nodes {
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, GoalSpec{Text: p.Text, VulnClass: p.VulnClass})
		}
	}
	return out
}
