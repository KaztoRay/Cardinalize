package agent

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
)

// 본 파일은 「내장 도구」를 순수 코드에서 열거 가능하고 DB로 덮어쓸 수 있는 카탈로그로 변환:
//   - BuiltinToolSeeds(): 세 실행 agent의 내장 도구 세트를 seed 기록으로 전개(key +
//     설명 + 파라미터 schema + 기본 바인딩 agent), 서버 부팅 시 멱등으로 tools 테이블에 시딩하도록 제공.
//   - ToolResolve 훅: 런타임에 DB 의 tools 행에 따라 장착된 도구에 「agent 별 필터」 적용 +
//     설명/schema 재정의 + 파라미터 기본값 주입」. key/handler 는 여전히 코드 계층, DB 는 「산문과 기본값」만 변경」.
// handler(Call 동작)은 항상 코드에서 옴——DB 그것을 바꿀 수는 없고 모델이 보는 설명과 기본 입력 파라미터만 바꿀 수 있음.

// ToolSeed 내장 도구의 seed 가능한 스냅샷: key는 곧 CoreTool.Name()(handler와 강하게 결합),
// UI 읽기 전용), Desc/Schema는 코드 내 도구 정의에서 가져오며, Agents는 코드 기본값이 그것을 어떤 것들에 부여했는지 agent.
type ToolSeed struct {
	Key    string         // = CoreTool.Name(), 기본 키, 변경 불가
	Desc   string         // 최상위 설명(UI 에서 오버라이드 가능)
	Schema map[string]any // 파라미터 JSON-Schema(구조는 읽기 전용, description/default 는 UI 에서 변경 가능)
	Agents []string       // 기본 바인딩된 agent key(worker/planner/mainagent)
}

// builtinToolsByAgent '읽기 전용 빈 껍데기' ToolSet(nil stores)으로 각 실행 agent의 다음을 구성
// 도메인 도구 집합. 도구 생성 함수는 클로저를 Spec에 넣기만 하고 생성 시 store를 역참조하지 않으므로 nil 안전——
// 이 도구들은 여기서 Name()/Description()/InputSchema() 읽기에만 사용, 절대 다음 하지 않음 Call.
//
// 의도적으로 SDK 범용 도구를 【포함하지 않음】 actool.DefaultTools()(Read/Write/Edit/MultiEdit/LS/Glob/
// Grep/Bash): 각 agent가 고정적으로 보유하며 '누구에게 바인딩할지'의 선택이 없고, 설명은 대부분 ...에 있음 Prompt()
// 안에(이 테이블은 Description() 만 덮어써서 반쪽 오버라이드의 오도를 야기). 안 함 seed → DB 행 없음 → ToolResolve
// 그대로 통과, 재정의 안 함, 동작은 이전과 동일. artex 자체 도메인 도구만 테이블에 등록되어 관리 가능.
func builtinToolsByAgent() map[string][]actool.CoreTool {
	ts := NewToolSet(nil, "")
	return map[string][]actool.CoreTool{
		"mainagent": ts.MainAgentTools(),
		"planner":   ts.PlannerTools(),
		"worker":    ts.WorkerTools(),
		// goals(목표 분해기)는 기본적으로 set_goals + set_constraints 바인딩: 이들로 분해된 목표를,
		// 추출한 작업 제약을 DB에 기록. mainagent와 동일한 관리 도구를 공유하며, web 측에서 설명/schema를 바꾸고 agent별로 선택 가능.
		"goals": {ts.setGoals(), ts.setConstraints()},
		// auto 기본으로 취약점 보고 + 자산 관리 도구 바인딩, 다른 도메인 도구는 UI에서 필요에 따라 체크 가능.
		// 새 DB는 이 seed로 기록; 기존 DB는 seedAutoDefaultBindings로 마이그레이션.
		"auto": {ts.addFinding(), ts.insertAssets(), ts.addCompanyScope(), ts.listAssets(), ts.listCompanies()},
		// pentest(독립 침투 agent) 기본 바인딩: 자산 조회 / 자산 삽입 / 취약점 보고 / 취약점 조회 / 기업 조회.
		// 새 DB 는 이 seed 로 기록됨; 구 DB 는 seedPentestDefaultBindings 로 마이그레이션.
		"pentest": {ts.listAssets(), ts.insertAssets(), ts.addFinding(), ts.listFindings(), ts.listCompanies()},
	}
}

// defaultUnbound: 이 system 도구들은 평소대로 목록에 들어감(web 에서 보이고 agent 별 수동 체크 가능), 그러나
// 기본 【아무것도 바인딩 안 함 agent】——ToolResolve 빈 바인딩 도구는 모든 agent에 대해 일괄 폐기, 명시적으로 해야 함 opt-in.
// 특정 agent의 base 도구 집합에 여전히 남아 있는 이유(예 goal_met가 PlannerTools에 있음): 첫째는 seed가 가능하도록
// 그것을 구성하여 desc/schema 획득, 둘째는 사용자가 수동으로 재바인딩한 뒤 런타임 base에 그것이 있어야 ToolResolve가 유지할 수 있음.
//
// goal_met: 하나씩 prove_goal 하는 것을 우회하고 전역에서 바로 【전체 작업 완료】를 선언, 가중치가 크고 오판 위험이 있으며 또한 ~와
// 「prove_goal 마지막 목표 표시 → 자동 마무리」와 중복되므로, 기본적으로 어떤 agent 에도 주지 않고, 필요할 때 수동으로 바인딩.
var defaultUnbound = map[string]bool{"goal_met": true}

// BuiltinToolSeeds 각 agent 의 내장 도구 집합을 중복 제거 병합해 seed 목록 생성: 동명 도구(예 list_assets
// 여러 agent 가 모두 가짐)를 하나로 합성, Agents 는 합집합; defaultUnbound 의 도구는 강제로 빈 바인딩.
func BuiltinToolSeeds() []ToolSeed {
	byAgent := builtinToolsByAgent()
	order := []string{"mainagent", "goals", "planner", "worker", "auto", "pentest"}

	type acc struct {
		tool   actool.CoreTool
		agents []string
	}
	m := map[string]*acc{}
	var keys []string
	for _, ak := range order {
		for _, t := range byAgent[ak] {
			a, ok := m[t.Name()]
			if !ok {
				a = &acc{tool: t}
				m[t.Name()] = a
				keys = append(keys, t.Name())
			}
			a.agents = append(a.agents, ak)
		}
	}

	out := make([]ToolSeed, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		agents := a.agents
		if defaultUnbound[k] {
			agents = []string{} // 디렉터리 등록, 수동 바인딩 가능, 하지만 기본적으로 어떤 agent에도 제공 안 함(저장 [] null이 아니라, 다른 도구와 일치)
		}
		out = append(out, ToolSeed{
			Key:    k,
			Desc:   a.tool.Description(),
			Schema: a.tool.InputSchema(),
			Agents: agents,
		})
	}
	return out
}

// ToolResolve, if set, post-processes an agent's fully-assembled tool list against
// the DB tools table: it drops tools not bound to this agent (or globally disabled)
// and wraps the rest so the model sees the DB-overridden description/schema and
// 기본 입력 인자 get injected. Tools with no matching DB row (MCP/skill/host tools like
// traffic) pass through untouched. nil = tools unchanged. Wired in server/assembly.go.
var ToolResolve func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool

// DecorateTool wraps t so Description()/InputSchema() report the DB overrides and
// Call() injects scalar parameter defaults (from schema's "default" props) whenever
// the model omitted them. Name/Prompt/permission/scheduler flags delegate to t, so
// the tool's identity and handler are unchanged. Empty desc/schema fall back to t's.
func DecorateTool(t actool.CoreTool, desc string, schema map[string]any) actool.CoreTool {
	if desc == "" {
		desc = t.Description()
	}
	if len(schema) == 0 {
		schema = t.InputSchema()
	}
	return &overriddenTool{CoreTool: t, desc: desc, schema: schema}
}

// overriddenTool is a CoreTool decorator: it embeds the original (so all behavioral
// methods — Prompt/IsReadOnly/IsConcurrencySafe/CheckPermissions/Name — delegate)
// and overrides only the model-facing description/schema plus default injection.
type overriddenTool struct {
	actool.CoreTool
	desc   string
	schema map[string]any
}

func (o *overriddenTool) Description() string         { return o.desc }
func (o *overriddenTool) InputSchema() map[string]any { return o.schema }

func (o *overriddenTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return o.CoreTool.Call(ctx, injectDefaults(in, o.schema), tc)
}

// injectDefaults fills scalar parameter defaults declared in the (possibly edited)
// schema into the input JSON whenever the model omitted the field or left it empty/
// null. Structure (names/types/required) is untouched — only기본값 are merged in.
func injectDefaults(in json.RawMessage, schema map[string]any) json.RawMessage {
	defs := scalarDefaults(schema)
	if len(defs) == 0 {
		return in
	}
	m := map[string]json.RawMessage{}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return in // non-object input: don't touch it
		}
	}
	changed := false
	for k, dv := range defs {
		if cur, ok := m[k]; !ok || isEmptyJSON(cur) {
			m[k] = dv
			changed = true
		}
	}
	if !changed {
		return in
	}
	b, err := json.Marshal(m)
	if err != nil {
		return in
	}
	return b
}

// scalarDefaults extracts properties[k]["default"] for scalar params (string/
// integer/number/boolean). Array/object defaults are skipped: merging them is
// ambiguous and not worth the surprise.
func scalarDefaults(schema map[string]any) map[string]json.RawMessage {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	out := map[string]json.RawMessage{}
	for name, raw := range props {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		dv, ok := p["default"]
		if !ok || dv == nil {
			continue
		}
		switch p["type"] {
		case "string", "integer", "number", "boolean":
			if b, err := json.Marshal(dv); err == nil {
				out[name] = b
			}
		}
	}
	return out
}

func isEmptyJSON(raw json.RawMessage) bool {
	s := string(raw)
	return s == "null" || s == `""`
}
