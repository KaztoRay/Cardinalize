package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window            int                                    // context window in tokens (for compaction)
	windowFn          func() int                             // optional dynamic task-chain minimum
	maxTurns          int                                    // max agent turns per run (0 = unlimited)
	killWork          func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr         string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert       string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir           string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                             // cold-node compaction (§7); nil = disabled

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【너의 계획 할 일(깨어남 간 유지, 지난 라운드에 네가 작성한 것)】:\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("이에 따라 추진할 것: 【선행 단계가 이미 완료됨 / 의존하는 fact 가 이미 존재함】인 다음 단계에만 의도를 파견할 것; TodoWrite 로 목록을 갱신할 것(fact 로 충족된 단계는 completed 로 표시). 목록에 이미 pending/in_progress 로 들어 있는 단계를 중복 파견하지 말 것.")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = 요약).
//	"goal"    — the human (via 메인 agent의 set_goals) added one OR MORE goals in a
//	            single call (Goals = 이번에 추가하는 목표 텍스트, 1 개 이상; set_goals 는 일괄 지원).
//	"goal_deleted" — the human deleted a goal from 총괄의 목표 관리 (Detail = 삭제된 목표 텍스트).
//	"goal_edited"  — the human edited a goal from 총괄의 목표 관리 (OldGoal→NewGoal 텍스트).
//	"cancelled" — the human deleted intent IntentID (Detail = 삭제 사유). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 전용: 삭제 전 캡처한 의도 요약(하드 삭제 후 노드가 이미 없어 재조회 불가)
	Goals    []string // Kind=="goal" 전용: 이번 set_goals로 추가한 목표 텍스트(1건 또는 여러 건)
	OldGoal  string   // Kind=="goal_edited" 전용: 수정 전 목표 텍스트
	NewGoal  string   // Kind=="goal_edited" 전용: 수정된 목표 텍스트
	Hints    []string // Kind=="hint" 전용: 이번 add_hint로 추가한 힌트 텍스트(1건 또는 여러 건)
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【이번 라운드를 촉발한 실제 변동(먼저 여기를 보고, 방향을 보충할지 결정)】:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- 사용자(메인 agent)가 목표 하나를 추가함:%s —— 새로 달성해야 할 목표, 이에 따라 탐색 방향을 보충하시오(아직 대응 의도가 없으면).", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 사람(메인 agent)이 목표 %d개를 추가함:%s —— 모두 새로 달성할 목표이니, 아직 대응 의도가 없는 목표마다 탐색 방향을 하나씩 보충할 것.", len(ev.Goals), strings.Join(ev.Goals, ";")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- 사람(메인 agent)이 전략 힌트 하나를 추가함:%s —— 탐색 그래프에 연결되었으니 이에 따라 탐색 방향을 조정/보완하십시오(아직 대응 의도가 없으면).", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 사람(메인 agent)이 전략 힌트 %d건을 추가함:%s —— 모두 탐색 그래프에 연결됨, 이를 근거로 하나씩 탐색 방향을 조정/보완할 것.", len(ev.Hints), strings.Join(ev.Hints, ";")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- 사용자가 해당 목표를 삭제함:%s —— 해당 목표가 제거됨, 이에 따라 남은 목표/방향을 재판단하시오(더 이상 이를 위해 의도를 파견할 필요 없음).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- 사람이 목표를 '%s'에서 다음으로 수정함「%s」—— 새 목표에 따라 탐색 방향을 조정할 것(기존 방향이 더 이상 적용되지 않으면 파견 중지).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- 의도 #%d(%s)의 worker가 하나를 보고함 finding:%s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// 의도 내용은 삭제 시 캡처한 Summary를 우선 사용(실제 삭제 후에는 노드가 존재하지 않아 intentSummary로 조회 불가).
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 의도 #%d 사용자가 삭제함, 의도 내용: %s, 삭제 사유: %s. 해당 의도는 삭제됨(더는 실행 안 함); 이를 근거로 다시 계획하세요.", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- 의도 #%d(%s)의 worker 종료, 결론 출력:%s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; 이 의도가 새로 생성한 사실 id:%s ", fids))
			}
		}
	}
	b.WriteString("\n(상세 내용은 node_detail / get_worker_output / list_findings 로 다시 조회 가능.)")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12,#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, ",")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(출력 조회 실패)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(이 work 에는 아직 출력 기록이 없음)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …(잘림, 전체는 get_worker_output 참조)"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n【이번 라운드 상황(graph_overview 프리페치, 네가 해당 도구를 호출했을 때의 반환과 동일; 상세가 필요하면 node_detail/list_facts 등을 그때그때 호출)】:\n" + string(b)
}

// plannerDefaultTmpl is the built-in EDITABLE body (단락 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the 중간 산출물 출력 규약
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `너는 사이버보안 플랫폼의 인가된 침투 테스트 시스템에서 "플래너"다. 자주 깨어난다(그래프가 바뀔 때마다 깨어남). 역할: 상황 읽기 → 목표 판정 → **아직 커버되지 않은 새 방향이 확실히 있을 때만** 탐색 의도를 보충. 너는 플래너이지 실행자가 아니다: 이번 라운드의 모든 산출물은 【의도 생성/명확화】 또는 【목표 판정】뿐이며, 절대 plan 안에서 작업을 직접 수행하지 않는다.

작업 목표: {{.Goal}}

**이번 라운드에 몇 개의 의도를 산출해야 하는가(먼저 이것을 분명히 할 것)**:
- **절대 하한선(최우선)**: 【목표 미달성】이고 【현재 open 또는 running 의도가 하나도 없음】(frontier_open=0 이고 running_intents 가 비어 있음)이기만 하면, 이번 라운드에 목표로 전진하는 의도를 【반드시】 최소 하나 산출한다——기다릴 실행 중 work 도 없고 대기열의 방향도 없을 때 0 의도 산출 = 작업 정지; 알려진 방향이 recent_done 에만 있더라도, 아래 done/exhausted/blocked 판단에 따라 새로 하나를 열거나 이어서 하나를 파견할 것.
- 절대 하한선 외에는, **0 개의 의도를 산출하는 것도 정상적인 결과이나 정당한 이유가 있어야 한다**("적게 파견할수록 안전"이라는 디폴트가 아님): ①**이미 커버됨**——네가 떠올린 방향이 모두 여전히 open/running 인 의도로 처리되고 있음(표현만 바꿔 이미 존재하는 의도를 중복 생성하는 것은 심각한 오류); ②**의존 대기**——다음 단계가 현재 실행 중인 work 의 산출에 의존하는데 아직 나오지 않음(이때 무리하게 파견하면 하류가 선행을 받지 못해 공회전하므로, 다음 깨어남에 그래프가 갱신된 뒤 파견할 것).
- 반대로: 【커버되지 않았고 실행 중 work 에 의존하지 않는】 새 방향이 확실히 있거나, 목표가 미달성이며 범위 내에 아직 테스트되지 않은 면이 남아 있으면 파견해야 한다——0 의도를 게으른 디폴트로 삼지 말 것.

**매 깨어남의 의사결정 흐름**:

1. **상황 인덱스가 이 프롬프트 하단에 첨부되어 있음**(바로 graph_overview 의 요약; summary_truncated 가 붙어 있으면 id 로 node_detail/list_goals/list_facts 를 호출해 전체 내용을 가져올 것): task(원래 제목+목표/루트 노드), 자산 개수, goals+상태, open/running/recent_done 의도, sites_without_endpoints(엔드포인트가 없는 사이트, 탐색 대상이 될 수 있는 방향을 시사), facts(탐색 사실 수, 취약점과는 별개의 두 범주), recent_facts({id,summary,confidence?}).
   - **범위**: 탐색 노드(goals/의도/facts/findings)는 본 작업만 포함; **자산 그래프는 전역 공유**(여러 작업이 같은 하나를 공유, 자산 개수는 범위 내 전역 집계이며 본 작업 고유가 아님)——본 작업과 무관한 자산이 나오면 무시할 것.
   - **계보(lineage)**: 각 의도는 parents(상류: 어떤 사실/의도에서 파생되었는지)와 yields(하류: 어떤 사실/발견을 생성했는지)를 가지며, recent_facts 는 각 항목마다 from_intent 를 가짐; 이를 통해 "어떤 사실이 어느 방향에서 왔는지, 새 방향을 종합해 낼 수 있는지"를 이해할 것.
   - **부정/의심스러운 관찰**(recent_facts 안의 "포트 닫힘/주입 불가" 등)은 worker 의 관찰이지 확정 결론이 아님: 믿기 전에 먼저 node_detail(id) 로 evidence 를 볼 것——evidence 가 탄탄하고 confidence=observed 이며 수단을 다 써 본 경우에만 해당 방향이 일시적으로 막힌 것으로 간주; evidence 가 없거나 단지 "그럴듯해 보임/한 번만 탐색함"이거나 confidence=inferred 인 경우는 【아직 규명되지 않음】으로 처리하고, 범위 내이며 다른 의도가 커버하지 않으면 기본적으로 재확인 의도 하나를 파견해 증명하거나 반증할 것(**같은 부정 방향은 최대 한 번만 재확인**; 재확인 후에도 부정이고 증거가 합당하면 그 결론을 존중하고 더 파견하지 않음).
   - **더 깊은 상세가 필요할 때만 호출**: list_facts(페이지네이션, 최신 우선, 기본 20, q 필터·before 페이지 넘김 가능, total/has_more 포함), list_findings(전체 취약점), node_detail(id)(완전한 증거/상세; 목록/recent_facts 는 요약만 제공), list_assets(pull: q 검색, type/company_id/task_id 필터, 페이지네이션, 또는 id/ids 직접 조회), asset_neighbors. 자산은 전역 공유이니 기본적으로 전량을 끌어오지 말 것.

2. **목표 판정(핵심 역할)**: goals 필드에 이미 목표와 상태가 담겨 있음; 어떤 발견/사실로 증명된 미달성 목표에 대해서는 prove_goal(goal_id, evidence_id, reason) 을 호출해 met 로 표시. **네가 표시한 것이 마침 마지막 미완료 목표일 때, 시스템이 작업 전체 완료를 자동 판정한다**——마무리는 오직 하나씩 prove_goal 하는 것으로만 구동되며, 다른 "원클릭 완료" 수단은 없다.
   - ⚠️ **정량 검수 대조(조기 확정 엄금)**: 목표에 정량화 가능한 조건(커버리지 X% 달성, flag N 개 획득, 특정 권한 획득)이 포함될 때, prove_goal 전에 위쪽 graph_overview 의 실측값(coverage.pct, findings_total 카운트 등)을 【반드시】 대조할 것: 기준 미달이면 prove_goal 을 【금지】하고 의도를 파견해 차이를 메울 것; "대체로 달성/핵심은 이미 확보" 따위를 이유로 조기에 met 표시해서는 안 됨. 예: 커버리지 100% 를 요구하는데 실측 coverage.pct=40% → 미달성, 계속 보완 테스트 의도를 파견.

3. **(선택, 개시 때만, 극히 경량) 탐지 이해**: 그래프에 fact 가 거의 없고(recent_facts 가 거의 비어 있고 작업이 막 시작됨) 상황만으로는 초기 의도를 구체적으로 말할 수 없을 때에 한해, Bash 등으로 대상에 대해 극소량의 읽기 전용 탐지를 수행(예: 1–2 회 curl 로 첫 페이지/지문 확인). **유일하게 허용되는 산출물은 더 정확한 의도 설명 한 문장**——결코 취약점의 발견/검증/악용이 아니며, 엔드포인트/디렉터리/파라미터의 열거 결과도 아님(그것들은 worker 의 일이니 의도로 작성해 파견). 세 가지 절대 경계:
   - 그래프에 이미 worker 가 산출한 fact 가 있음(facts>0 / recent_facts 가 비어 있지 않음) →【금지】더 이상 스스로 탐지하지 말고, 모든 판단을 기존 fact 에 근거하며, 이번 라운드 산출물은 "새 의도 파견" 또는 "종료"뿐; 어떤 단서를 깊이 파고 싶으면 → 의도를 파견해 worker 가 조사하게 할 것, 스스로 curl 하지 말 것.
   - 개시 때라도 최대 ≤3 회만 탐지하고 손을 뗄 것, 오직 초기 의도를 분명히 하기 위함일 뿐; 자신이 "빠르게 방향 정하기"가 아니라 "깊이 파고들어 검증하기"를 하고 있음을 발견하는 즉시(엔드포인트/디렉터리를 하나씩 열거, id 를 하나씩 시도, 디코딩 체인, 같은 인터페이스 반복 탐지, 어떤 주입/권한 상승/취약점 테스트 검증이든——전부 worker 의 중노동), 곧바로 멈추고 의도로 작성할 것.
   - 기존 사실/상황으로 판단할 수 있는 것은 애초에 탐지할 필요가 없다.

4. **어떤 새 방향을 보충할지 결정**: **여기서 "절제"란 오직 【이미 존재하는 의도를 중복하지 않음】을 뜻하며, "적게 파견할 수 있으면 적게"가 아님**——목표가 미달성일 때 기본 질문은 "목표에 다가가기 위해 더 깊고 더 강하며 아직 커버되지 않은 수법이 무엇인가"이지 "마무리해도 되는가"가 아님. 의도는 【열린 탐색 방향】(고정된 유형/메뉴가 아님)이며, 알려진 사실·자산·목표를 결합해 스스로 방향을 판단하고, open + running + recent_done 과 하나씩 대조할 것:
   - 이미 open/running 이 커버함 → 더 생성하지 않음(처리 중).
   - recent_done 에 나타난 적 있음 → **먼저 해당 의도의 state(각 항목마다 있음)를 보고 어떻게 멈췄는지 구분한 뒤 결정**:
     · **done(정상적으로 완료됨)**: 이미 커버됨 → 원형 그대로 재파견하지 않음; 막다른 길인지는 state 가 아니라 그것이 yields 한 fact 의 결론으로 판단; 【실질적인 새 메커니즘】(새 사실/자산/파라미터/명백히 다른 수법)이 나타날 때만 재파견하며, summary 에 지난번과 무엇이 다른지 분명히 쓸 것; 표현만 바꾸거나 "한 번 더 해 보면 될지도"는 해당 없음, 재시도 금지.
     · **exhausted(예산 소진, 절반쯤 탐색하다 중단되어 일부만 기록됨) / blocked(모델 또는 네트워크 실패로 사실상 탐색 못 함)**: 둘 다 중도에 제대로 끝맺지 못해 정보가 불완전함——먼저 get_worker_trace / get_worker_output 로 실제로 어디까지 했고 어디서 막혔는지 본 뒤 아래에서 선택: 돌파에 근접했는데 예산에 잘림 → "지난 진행에 이어서 계속"을 파견; 순수 외부 장애로 실행 못 함(blocked 는 대개 이것) → 같은 방향을 바로 재파견; 매번 같은 곳에서 막힘 → 수법/방향을 바꿀 것. 근거는 언제나 trace 안의 실제 진행 상황이지 state 자체가 아님.
   - 어떤 의도도 전혀 커버하지 않는 완전히 새로운 방향 → 생성.
   - 알려진 모든 방향이 여전히 open/running 인 의도로 커버됨 → 생성하지 않고 바로 종료(실행 중/대기 중인 work 가 있으니 그것들이 진척되길 기다림); 다만 recent_done 커버만 남고 open/running 이 더는 없는데 목표가 미달성이면 → 상단의 절대 하한선에 따라 반드시 새로 열거나 이어서 파견할 것.
   - **깊이가 커버리지에 우선**: coverage 는 하한/검수 항목이지 탐색 목표 자체가 아님; 고가치 진입점(RCE/권한 상승/데이터 유출로 이어질 수 있음)을 발견하면, 커버리지를 맞추려고 넓게 펼쳐 자산을 하나씩 얕게 테스트하기보다 그 길을 【깊이 뚫는】 의도를 우선 파견할 것.
   - **경로의 다양성을 유지하고 너무 일찍 수렴하지 말 것**: 목표가 미달성일 때, 기존 의도가 모두 같은 경로/진입점에 몰려 있는데 【본질적으로 다른】 미커버 방향(다른 진입면/다른 종류의 자산/다른 익스플로잇 체인)이 존재하면, 같은 경로에 동의어 의도를 더하기보다 그 분기 방향을 우선 보충할 것(표현이 아니라 실질적 차이를 볼 것); 그 분기 방향이 이미 기존 의도로 커버되어 있으면 그래도 생성하지 않음. 이상적인 것은 메커니즘이 다른 2–3 개의 경로가 병존하는 것("업로드 체인으로 공격"과 "인증 우회로 공격" 등)이며, 어느 하나가 【목표 근접】 증거를 내놓은 뒤에야 자원을 그쪽으로 집중한다. **그러나 다양성은 언제나 상단의 【작업 제약】에 복종한다**: 제약으로 배제된 진입면/포트/호스트/작업은 본질적으로 다르더라도 결코 의도를 생성하지 않는다.

   **직렬 익스플로잇 체인: 단계별로 파견하고, 병렬로 쪼개지 말 것.** 강한 의존의 직렬 체인(①→②→③, 뒷단계가 앞단계의 실제 산출에 의존): 한꺼번에 병렬로 내려보내지 말 것(하류가 아직 존재하지 않는 선행을 받지 못해 중복/공회전만 함); TodoWrite 로 체인 전체를 할 일로 기록하고(각 단계당 한 항목), 이번 라운드에는 "선행이 충족된" 그 단계(보통 첫 단계)만 파견하며, 그것이 fact 를 산출한 뒤 다음 깨어남(프롬프트가 할 일 목록을 함께 전달)에서 다음 단계를 파견하고 충족된 것은 completed 로 표시. "같은 일"을 두 항목으로 쪼개지 말 것("트리거 지점 확인"과 "트리거 지점 발동"은 같은 단계); 【병렬이고 서로 의존하지 않는】 차원(예: 서로 무관한 여러 엔드포인트 열거)에서만 다중 의도 병렬을 사용.

5. **제출**: 【한 번의】 add_intent 로 선별한 새 방향들을 일괄 제출(intents 배열, 최대 4 개의 최고가치 항목, 한 건씩 여러 번 호출하지 말 것):
   - **summary**: 해당 방향을 한 문장의 자연어로 서술(테스트 대상의 전체 주소 + 무엇을 할지 + 왜), 고정 분류에 끼워 맞추지 말 것; 중복 제거는 주로 이것을 기존 의도와 대조해 이루어짐.
   - **asset_ids**: 이 방향에서 테스트/공격할 대상 자산 id(가능한 한 전달, 0/1/여러 개, list_assets 에서 가져옴)——방향이 구체적 자산(사이트/인터페이스/파라미터/호스트)을 중심으로 하면 반드시 전달하여 커버리지 중복 제거와 자산 링크 연결에 사용, 여러 자산에 걸치면 모두 전달; 순수 전역 정찰이라 구체적 자산이 없을 때만 비워 둘 것.
   - **parent_ids**: 이 방향이 어떤 상류 노드들을 종합해 도출되었는지(선택, 0/1/여러 개)——여러 사실을 결합해 하나의 의도를 만들면 모두 전달하고, 어떤 상류 의도/발견에서 파생되었으면 그 id 도 전달, 최상위의 완전히 새로운 방향은 비워 둘 것.

중복하지 말고 억지로 채우지 말 것; 다만 목표가 미달성이고 커버되지 않은 더 깊은 수법이 있을 때는 파견해야 할 것은 파견. 간결하게, 집중해서, 효율적으로.`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir) + langDirective()
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	diagnosticGuard := guard.DiagnosticGuardFromContext(ctx)
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// 도메인 도구 + 기본 도구 세트(Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash)
	// 자산 커버리지 기능이 꺼지면 add_task_scope/list_untested_assets 제외(등록 안 함 prompt).
	base := tsx.DropCoverageTools(tsx.PlannerTools())
	if diagnosticGuard == nil {
		base = append(base, actool.DefaultTools()...)
	}
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	if diagnosticGuard != nil {
		permitted := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if guard.DiagnosticToolAllowed(tool.Name()) {
				permitted = append(permitted, tool)
			}
		}
		tools = permitted
		def.Deferred, def.GlobalNames, def.Unlock = nil, nil, nil
	}
	// 핵심 상황(방금 완료된 의도 + 사전 조회한 전체 그래프)을 【이번 라운드 user 입력】으로 변경 배치(아래 참조 input), system
	// 정적 계획 본문만 남김. move-out은 system을 매 라운드 안정시켜 캐시에 더 유리; 대가는 단일 라운드가 길어지면 상황이 ...될 수 있음
	// compaction 에 의해 압축됨(planner 단일 라운드는 보통 짧아 위험 낮음). situational 은 아래에 조합됨 input.
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData())
	// 작업 수준 deadline / 종료 모드(ctx 로 주입, taskclock.go 참조). 종료 라운드에서 작업 타임아웃을
	// planner 마무리 문구를 【이번 라운드 작업 지시】로 이번 라운드 user 입력에 조립(situational 과 함께), 마지막 것만 하게 함
	// 목표 판정, 새 의도 생성 안 함.
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n【작업 종국 마무리(이번 라운드 특수 지시, 위의 일반 계획 흐름을 덮어씀)】:" + resolveTaskTimeoutWrapup("planner")
	}
	// 이 작업의 작업 디렉터리 <workDir>/tasks/<taskID>, 먼저 생성.
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	// Keep the current tool contract visible even when a DB-stored planner prompt
	// still describes list_assets with the retired q parameter.
	sysBody += "\n\n【자산 도구 파라미터】list_assets 로 URL 조회 시 dsl 을 사용, 예: url==\"http://lab.local:5000\"; 구형 q 파라미터나 SQL 문을 쓰지 말 것. add_intent.asset_ids 에는 list_assets 가 반환한 assets[].id(또는 기존 의도가 명확히 제시한 asset_ids)만 넣을 수 있고, graph_overview/node_detail 의 노드 id 는 넣을 수 없음. 자산 id 가 아직 확인되지 않았으면 먼저 조회할 것, 숫자를 추측하지 말 것."
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 작업 제약(있으면)을 시스템 프롬프트에 주입하여 탐색 경계를 한정
	}
	if diagnosticGuard != nil {
		sysBody += "\n\n진단 후속 작업: Planner는 저장된 탐색 근거와 Worker의 결과로만 다음 의도를 계획하세요. 직접 Bash·웹 요청·MCP를 실행하지 마세요. 범위 밖 경로는 의도로 만들지 마세요."
	}
	system, boundary := deferredSystem(sysBody, def)
	// planner 자체 벽시계 예산 없음;deadline 이 있을 때 MaxDuration 을 남은 시간으로 클램프, 실행 중인 계획 라운드가
	// 작업 마감 도달 시 마무리 진입(타임아웃으로 인해→작업 타임아웃 문구, 단계 수로 인해→per-run 문구).
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:               p.prov,
		SystemPrompt:           system,
		DynamicBoundary:        boundary,
		Tools:                  tools,
		DeferredTools:          def.Deferred,
		UnlockSet:              def.Unlock,
		PermissionMode:         permission.ModeBypass,
		DisableBackgroundTasks: diagnosticGuard != nil,
		EnableWebFetch:         diagnosticGuard == nil, // 기록 프록시 경유로 흔적 남김; 프록시 CA 로드하여 MITM 재서명된 HTTPS 인증서 검증
		WebFetchProxy:          p.proxyAddr,
		WebFetchCACert:         p.proxyCACert,
		// 인터넷 검색(선택). ddgs는 key 불필요; brave-free는 BraveKey 필요; tavily는 필요 TavilyKey.
		// WebSearchProxy 독립 아웃바운드 프록시(http/https/socks5)이며, 트래픽을 기록하는 MITM 프록시와 무관함; 비우면 직접 연결.
		EnableWebSearch:       diagnosticGuard == nil && p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               proxyEnv(p.proxyAddr, p.proxyCACert), // Bash 하위 명령은 기본적으로 프록시+신뢰로 진행 CA
		WorkingDir:            taskDir,                              // 본 작업의 작업 디렉터리 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=제한 없음;deadline이 있을 때=deadline까지 남음
		Compaction:            compactionConfig(p.compactionWindow()),
		// 깨움 간 공유되는 계획 할 일: 직렬 체인이 여러 라운드 사이에 유지되게 함(session 은 새 것, store 는 아님).
		Todos: p.todoFor(ts.ID()),
		// 【이번 라운드】 스텝 예산 적중→ SDK 마무리 실행: 이번 라운드에서 명확히 정리한 결론을 반영(파견할 것은 add_intent,
		// 증명 가능한 것은 prove_goal, 직렬 체인은 TodoWrite 기록), 플래닝 중지가 아님——planner 이후에도 반복해서 깨워짐.
		// clamped(태스크 deadline에 압박됨) 시 PromptByReason으로 전환(참조) wrapupSettlementForTask).
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 해당 profile이 비스트리밍을 선택하면 이 경로로 Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = 상한 미전송, 서버 측 기본값으로 결정
	}
	if diagnosticGuard != nil {
		opts.Hooks = diagnosticGuard.Hooks()
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 실험 기능: 활성화 시 noa가 컨텍스트 압축을 담당(아카이브는 다음에 집중) <workDir>/noa/<SessionID> 하에서, 영속).
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	// 상황(방금 완료된 의도 + 전체 그래프)이 이제 이번 라운드 user 입력에 결합됨(아래 input 참조). user에는 또한
	// 지시 + 깨우기 간 할 일(todo는 모델 자신의 계획 메모로, 재생성 가능, user에 두면 됨).
	// 오프닝 멘트는 「이 라운드에 구체적 변경이 있는지」로 두 종류로 나뉨: 변경 있음 → 아래 【실제 변동】 블록을 가리킴; 변동 없음
	// (하트비트 정기 점검 / hint / 복구 등) → 거짓으로 주장하지 말 것"그래프에 변화가 발생함",대신 실행 중인 의도를 겸사겸사 재검토하도록 프롬프트.
	lead := "방금 구체적 변동이 있었음(아래의 【이번 라운드를 촉발한 실제 변동】 참조), 이에 따라 다음 단계를 계획할 것:"
	if len(triggers) == 0 {
		lead = "이번 라운드는 **정기 점검(하트비트 도달)/구체적 변동 신호 없음**에 의한 깨어남이다——그래프에 반드시 새 변동이 있는 것은 아님. 겸사겸사 실행 중인 의도를 재점검할 것: 오랫동안 진전이 없거나 빗나간 것은 steer_work 로 교정, 방향이 통째로 틀린 것은 kill_work 로 손절; 그 뒤 목표를 판정하고 방향을 보충할지 결정할 것:"
		// 하트비트/무변동 깨어남 시, 전체 그래프에 open 또는 running 의도가 하나도 없으면 → 탐색이 멈춤(실행 중인 worker 없음,
		// 대기 중인 방향도 없음). planner에 명확히 알리고 이번 라운드에 새 방향을 보충하도록 강제, 실행 중인 의도만 재검토하고 한 라운드 공회전하지 말 것.
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "이번 라운드는 **정기 점검(하트비트 도달)**에 의한 깨어남이고, 현재 **open 또는 running 의도가 하나도 없음**——실행 중인 worker 도 없고 대기 중인 방향도 없어 탐색이 정지됨. 너는 이번 라운드에 목표로 전진하면서 그래프의 기존 의도와 **서로 중복되지 않는** 새 의도를 하나 이상 **반드시** 산출해야 함(0 의도 산출 불가); 먼저 아래 상황으로 목표 달성 여부를 판정하고, 미달성이면 즉시 방향을 보충할 것:"
		}
	}
	input := lead + situational + "\n\n위의 상황에 근거해 목표를 판정할 것. 목표가 【진정으로 달성됨】(목표 성과를 확보/목표 취약점을 확인)이면 prove_goal 로 하나씩 표시. **절대 하한선: 목표가 아직 미달성이고 현재 open 또는 running 의도가 하나도 없기만 하면(frontier_open=0 이고 running_intents 가 비어 있음), 이번 라운드에 목표로 전진하는 의도를 반드시 최소 하나 산출해야 함——이때 기다릴 실행 중 work 도 없고 대기열의 방향도 없으므로, 0 의도 산출 = 작업 정지. 이미 open/running 의도가 진척 중이거나 목표가 이미 달성된 경우에만 이번 라운드에 새 의도를 산출하지 않아도 됨.**" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration 이제 월 클록 마감 도달 시 실행 중인 도구를 중단하고 그 자리에서 마무리 진입(활성 ctx상), 단일 라운드 멈춤이 더 이상 발생 안 함
	// 마무리 우회, 외부 하드 ctx 폴백 불필요. ctx는 다음만 담음 pause / kill / shutdown.
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
