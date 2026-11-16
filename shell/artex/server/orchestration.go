package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// 이 파일은 P2 '교차 작업 오케스트레이션 도구 집합'을 구현(docs/벤치마크 오케스트레이션 §2 P2). 이것들은 host 도구——필요
// Manager(임의 작업의 Store), Engine(일시정지), 그리고 작업 생성 흐름에 접근하므로 server 레이어에 위치.
// 읽기 계열 도구는 '기존 per-task 도구'를 대상 작업의 store로 리다이렉트하여 실행(임시 하나 생성 ToolSet
// 그리고 해당 도구를 Call), 이로써 완전히 동일한 로직을 재사용;제어류(spawn/pause)는 직접 호출 Manager/Engine.
// 이들은 트래픽 도구처럼 tools 테이블에 시드되고 agent 별로 바인딩됨(오케스트레이션 agent 에만 바인딩해야 보임).

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...) // 플랫폼 작업 도구(skill/도구/MCP 생성·수정, Auto용)
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] 로드 실패: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id 는 필수입니다"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("task 가 존재하지 않음: " + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)         // 범용 웨이크(전용 콜백이 없는 쓰기 작업은 이를 경유; 읽기 도구는 다음) no-op)
	tsx.SetNotifyHint(t.NotifyHint) // add_hint → 「사람이 전략 힌트 N건을 추가함」을 한 건 기록:…」트리거하여 깨움 planner
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"모든 작업 나열(id/설명/목표/상태/실행 시간/부모 작업/LLM 설정). 오케스트레이션 agent 가 이를 통해 전역을 파악하고, 어떤 작업이 너무 오래 멈춰 있는지, 각자 어떤 LLM 을 쓰는지 본다. 실행 시간: 실행 중=생성→현재, 종료 상태=생성→마지막 활동(초). llm_profile: 작업 planner/worker 가 쓰는 설정 이름, (활성 설정)=전역 활성 설정을 따름.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(활성 설정)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(삭제됨)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"사용 가능한 LLM 설정(profile) 나열: id/이름/모델/형식/현재 활성 설정 여부. id 로 spawn_task 의 llm_profile_id 파라미터에 하위 작업 전용 LLM 을 지정한다(예: 정찰에는 저렴한 모델, 익스플로잇에는 강한 모델). API Key 는 포함하지 않는다.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"하위 작업을 새로 만들고 탐색 엔진을 시작하며 task_id 를 반환한다. 하나의 일(예: 한 문제/하나의 목표)을 독립 작업으로 분리하는 데 쓴다. parent_ref 선택: 현재 오케스트레이션과 연관된 부모 작업 id 를 채워 부모-자식 연관을 만든다.",
		objSchema(map[string]any{
			"description":            strParam("작업 설명(짧은 제목)"),
			"goal":                   strParam("작업 목표(무엇을 달성할지)"),
			"parent_ref":             strParam("선택: 부모 작업 id(부모-자식 연관)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("선택: 읽기 전용 상속 소스 태스크 id 목록(최대 %d 개). 하위 태스크는 이 태스크들이 이미 밝혀낸 자산/결론을 시작점으로 읽기 전용 참조 가능; parent_ref 의 순수 부모-자식 포인터와 달리, 이는 내용 상속.", db.MaxTaskSourceCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "선택: 이 하위 작업의 planner/worker 가 쓸 LLM 설정 id 지정(list_llm_profiles 참조); 비우면 부모 작업을 상속하고, 다시 전역 활성 설정으로 폴백"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "선택: 작업 단위 타임아웃(초). 시점이 되면 우아한 마무리를 트리거하고 timeout 종료 상태로 진입; 비우거나 0 = 무제한"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "선택: planner 하트비트 트리거 간격(초). 직전 계획 종료/작업 시작으로부터 이 값만큼 지나고 그 사이 트리거가 없으면 → 계획 한 라운드 트리거(교착 방지 폴백 + 진행 중인 worker 감독 깨우기). 비우거나 0 = 기본 600(10min);"},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "선택: 단순 작업에는 켤 수 있으며, 생성 시 시드 의도(내용=설명+목표) 하나를 바로 하달해 worker 가 첫 planner 라운드를 기다리지 않고 바로 테스트를 시작하게 한다; 기본값 false(표준 방식인 먼저 계획 후 실행)."},
		}, "description", "goal"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "이름 없는 작업"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal 은 필수입니다"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// 읽기 전용 상속 소스 작업: 수량 상한 + 각 id의 유효성/중복 제거/존재 여부, 검증 규칙은 HTTP 작업 생성과 동일.
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("연결 태스크는 최대 %d 개 선택 가능", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("연관 작업 id 가 유효하지 않거나 중복됨"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("연관 작업 #%d 존재하지 않음", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			// LLM profile resolution: explicit id > inherit parent's pin > active(nil).
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM 설정 #%d 존재하지 않거나 설정 안 됨 API Key", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				SourceTaskIDs:        sourceIDs,
				LLMProfileIDs:        llmIDs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, a.ParentRef)
				}
			}
			// 공유되는 생성 후 프로세스로, HTTP 작업 생성(server.go createTask)과 동일 구간을 재사용 launchTask:
			// seed + 백그라운드에서 가시적으로 목표 분해(0라운드/LLM 스텝/건별)goal) + engine.Run.
			// seed_first_intent 기본값 false(표준 방식인 먼저 계획 후 실행);단순 작업은 work 하나를 바로 하달해 테스트하도록 켤 수 있음.
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent)
			return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "지정한 작업을 일시정지(해당 planner/worker 루프 정지).",
		objSchema(map[string]any{"task_id": strParam("일시정지할 작업 id")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task 가 존재하지 않음: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "지정한 작업의 탐색 그래프 개요 읽기(graph_overview 와 동일: 자산 개수/frontier/발견/커버리지 등), task_id 로 작업 지정.",
		objSchema(map[string]any{"task_id": strParam("작업 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "지정한 작업의 확인된 취약점 읽기(flag/PoC 포함; 각 항목에 id/task_id/intent_id/vulnclass/severity/요약/상태), task_id 로 작업 지정.",
		objSchema(map[string]any{"task_id": strParam("작업 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "지정한 작업에 전략 힌트 주입(해당 작업의 planner 가 다음 라운드에서 의도를 생성할 때 읽음).\n"+
		"★배치 우선: 여러 힌트를 hints 배열에 담아 한 번에 제출(ids 배열 반환, hints 와 길이·순서 동일, 실패 항목 id=0); 단건이면 hints 를 생략하고 최상위 text 를 바로 준다.",
		objSchema(map[string]any{
			"task_id":      strParam("작업 id"),
			"hints":        map[string]any{"type": "array", "description": "【이것을 우선 사용】힌트 배열, 각 요소 필드는 최상위와 동일(text/asset_ids/traffic_refs).", "items": objSchema(map[string]any{"text": strParam("힌트 내용"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[단건] 힌트 내용"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "고정할 자산 id(선택, 0/1/다수; 해당 작업 내의 자산 id)"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"지정한 작업 내 특정 work(의도)의 실행 과정 보기: get_task_worker_trace(task_id, intent_id) 로 단계 요약 보기; 추가로 step_ids=[...] 를 주면 해당 단계들의 전체 내용을 가져옴(한 번에 최대 5 개, 더 넘겨도 앞의 5 개만 반환).",
		objSchema(map[string]any{
			"task_id":   strParam("작업 id"),
			"intent_id": map[string]any{"type": "integer", "description": "의도 id(해당 작업 내의 work)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "선택: 전체 내용을 가져올 단계 id(한 번에 최대 5 개, 더 넘겨도 앞의 5 개만 반환, 나머지는 omitted_step_ids 에 나열됨)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "지정한 작업에서 어떤 work(의도)가 실행됐는지 + 각자의 단계 수 나열, 어떤 work 를 들여다볼 가치가 있는지 찾는 데 사용(이어서 get_task_worker_trace 사용).",
		objSchema(map[string]any{"task_id": strParam("작업 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "지정한 작업에서 키워드로 모든 work 의 실행 과정 검색(적중 단계 요약 + intent_id 반환).",
		objSchema(map[string]any{"task_id": strParam("작업 id"), "q": strParam("검색 키워드")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"지정한 작업 내 특정 탐색 그래프 노드의 전체 내용 읽기(발견/사실/의도/목표: 요약 + 상세/증거/PoC). id 는 탐색 노드 id(예: report_finding 이 반환한 것, 또는 list_task_findings 의 id). 취약점 보고서를 쓰기 전에 이것으로 해당 취약점의 전체 증거를 가져온다.",
		objSchema(map[string]any{
			"task_id": strParam("작업 id"),
			"id":      map[string]any{"type": "integer", "description": "탐색 그래프 노드 id(자산 id 아님)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write (SetFindingReportByNodeID) is keyed by node_id and
// task-agnostic, so this host tool needs no task_id / exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"이미 등록된 취약점에 【상세 보고서】작성/갱신(Markdown 전문, 전체를 통째로 덮어씀). finding_id 에는 report_finding 이 반환한 그 id(\"finding recorded: <id>\" 안의 숫자)를 넘긴다. 보고서 권장 포함 항목: 취약점 개요, 영향과 위험, 재현 단계, 증거/PoC, 수정 권고.",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "대상 취약점 id(report_finding 이 반환한 id)"},
			"report":           strParam("상세 보고서 전문, Markdown 형식"),
			"evidence_version": map[string]any{"type": "integer", "description": "get_finding_traffic 이 반환한 증거 version; 보고서가 새로운 증거 변경을 덮어쓰는 것을 방지하는 데 사용"},
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID) // 「숫자 또는 숫자 문자열」 파싱 재사용
			if nodeID <= 0 {
				return actool.Errorf("finding_id 가 유효하지 않음"), nil
			}
			n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return actool.Errorf(fmt.Sprintf("찾을 수 없음 finding_id=%d 해당 취약점 기록(먼저 report_finding 으로 등록)", nodeID)), nil
			}
			return actool.Text(fmt.Sprintf("finding %d report updated (%d chars)", nodeID, len(a.Report))), nil
		})
}

// deriveTaskStatus mirrors listTasks' status derivation for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds.
func (s *Server) seedOrchestrationTools() {
	// task-op + platform tools default-bind to the built-in Auto agent (본래 ~용으로 만들어짐
	// 운영 플랫폼). SeedTool 최초 삽입 시 적용;구 DB에 이미 seed된 행은 seedAutoDefaultBindings가 추가 바인딩.
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range s.orchestrationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if t.Name() == "bind_finding_traffic" {
			bindings = json.RawMessage(`["reporter"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	for _, t := range s.platformTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, autoAgents)
	}
	s.refreshBuiltinToolSchemas()
	s.seedAutoDefaultBindings()
	s.seedPlannerDefaultBindings()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind() // list_facts/list_companies/list_worker_traces worker에서 기본 바인딩 해제(일회성)
	s.seedWorkerReadbackRebind()  // 구 마이그레이션의 오삭제 복구: search_all_worker_traces/get_worker_trace/node_detail을 worker에 재바인딩(일회성))
	s.seedAutoReportFindingBinding()
	s.unbindGoalMetDefault()
	s.reseedGoalsPrompt()             // goals 프롬프트에 「작업 제약 추출」 스텝 추가 → 구 DB에 새 기본값 한 버전 추가(일회성)
	s.reseedMainAgentPrompt()         // mainagent 프롬프트에 「목표 달성 후 add_intent 로 목표 생성 여부 되물음」을 추가(일회성)
	s.reseedPlannerPrompt()           // planner 프롬프트: 「0 의도」 정당 사유 재작성 + 정량 검수 대조 추가(일회성)
	s.reseedWorkerPrompt()            // worker 프롬프트: 부정 결론 증거 임계치 추가(일회성)
	s.seedReporterAgent()             // 사전 설정「보고서 작성」agent + 도구 바인딩 + finding 트리거(일회성)
	s.upgradeReporterTriggerMessage() // 구 DB 마이그레이션 보완: reporter가 evidence_version을 회신하게 함(일회성))
	s.seedFindingTrafficTools()       // 선택적 증거 파라미터와 읽기 전용 증거 도구 추가, 사용자 설정 유지
	s.seedFindingWorkflowTools()
	s.reseedAllPromptsKorean()        // 모든 에이전트 프롬프트를 현재 한국어 기본값으로 강제 재시드(중국어→한국어 현지화, 일회성)
	s.reseedAllPromptsPunctuation()        // 에이전트 프롬프트의 전각 부호를 ASCII 정리본으로 재시드(일회성)
	s.reseedToolDescriptionsPunctuation()  // 모든 내장 도구 설명의 전각 부호를 ASCII 정리본으로 새로고침(일회성)
	// 참고: pentest의 기본 도구 바인딩은 마이그레이션 불필요——BuiltinToolSeeds 완전 신규 초기화 시에
	// list_assets/insert_assets/report_finding/list_findings/list_companies ~와 함께
	// pentest 함께 시드함(프로젝트에 아직 구 DB 없음, 마이그레이션 안 함).
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new param (e.g. spawn_task 의 llm_profile) never
// reaches an old DB otherwise. Preserves each tool's agent binding + enabled flag.
// Bump the flag whenever these tools' schemas/descriptions change in code.
func (s *Server) refreshBuiltinToolSchemas() {
	const flag = "tool_schema_refresh_v7_list_facts_paging"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
		}
	}
	// 동시에 일부 내장 agent 도구를 코드 기본값으로 갱신:
	//   - goal_met: 구 DB의 seed 설명에 포함됨“이번 라운드 계획 종료”의 오도, planner가 그것을 다음으로 간주하게 함
	//     “공회전 라운드 종료”의 수단, 막 시작하자마자 전체 작업 완료로 오판.
	//   - insert_assets: related 입력 파라미터 추가(자산이 현재 태스크와 관련 있는지 표시, 커버리지 포함 여부 결정),
	//     SeedTool 최초 삽입 only, 이미 seed 된 구 DB 의 schema 는 아니면 이 새 파라미터를 받지 못함.
	//   - list_facts: 페이지네이션으로 변경, limit/before/q 입력 파라미터 추가; 구 DB 가 이미 시드한 빈 schema 는 그러지 않으면
	//     도구 관리 페이지에 '파라미터 없음' 표시, 모델도 이 파라미터 설명들을 받지 못함.
	refreshBuiltin := map[string]bool{"goal_met": true, "insert_assets": true, "list_facts": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] orchestration/platform 도구 스키마를 코드 기본값으로 새로고침(1회성)")
}

// unbindGoalMetDefault removes goal_met's default "planner" binding ONCE (guarded by
// a settings flag), so existing DBs match the new default of NO agent. goal_met bypasses
// per-goal prove_goal to declare the whole task done — powerful/risky and redundant with
// the prove_goal→auto-complete path — so it ships unbound; users can re-bind it per agent
// in the UI. A user's own binding to another agent is untouched (we only strip planner).
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] goal_met planner 바인딩 해제 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedGoalsPrompt goals 목표 분해기의 프롬프트를 [현재 코드 기본값]으로 갱신】——기본 본문에 ~가 추가되었기 때문
// 「'먼저 작업 제약 추출(set_constraints) 후 목표 분해' 단계, 반면 SeedPromptIfEmpty는 최초 삽입만, 구 DB
// 기존 version 1 은 이 단계를 받지 못함. 여기서는 버전 관리로 【새 버전 추가】하고 전환(ResetPromptToDefault),
// 구 버전은 이력에 그대로 보존, 사용자가 커스터마이즈했다면 버전 기록에서 복원 가능. settings flag 로 가드 → 한 번만 수행;
// 이후 기본값이 또 바뀌면 이 flag를 bump. 완전 새 DB는 처리 불필요(SeedPromptIfEmpty가 이미 최신 기본값 seed함).
func (s *Server) reseedGoalsPrompt() {
	const flag = "goals_prompt_constraint_step_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 무관하게 한 번만 시도
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil || a == nil {
		return // 완전히 새 DB에 아직 agent 행이 없으면 seedPrompts가 최신 기본값을 바로 seed하므로 이 마이그레이션 불필요
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		return
	}
	// 신규 DB의 seedPrompts에 최신 기본값 seed 완료 → 현재 버전이 코드 기본값과 동일하므로 중복 버전을 추가할 필요 없음.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] goals 프롬프트를 새 기본값으로 재설정 실패: %v", err)
		return
	}
	log.Printf("[prompts] goals 프롬프트에 새 기본 버전을 추가함(작업 제약 추출 단계 포함, 일회성)")
}

// reseedMainAgentPrompt mainagent 프롬프트를 [현재 코드 기본값]으로 갱신】——기본 본문에 「목표 전부」가 추가됨
// 달성 후 add_intent로 의도를 직접 투입할 때 사람에게 정식 목표로 등록할지 되묻기' 안내, 반면 SeedPromptIfEmpty는 최초 삽입
// only,구 DB 의 기존 버전은 받지 못함. 버전 관리로 【새 버전 추가】하고 전환(ResetPromptToDefault), 구 버전은 여전히
// 이력에 보존, 사용자가 커스터마이즈했다면 버전 기록에서 복원 가능. settings flag 로 가드 → 한 번만 수행. 완전히 새 DB 는 처리 불필요
// (SeedPromptIfEmpty 이미 최신 기본값 seed됨). reseedGoalsPrompt와 완전히 동형.
func (s *Server) reseedMainAgentPrompt() {
	const flag = "mainagent_prompt_goalless_intent_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 무관하게 한 번만 시도
	a, err := s.m.pg.GetAgentByKey("mainagent")
	if err != nil || a == nil {
		return // 완전히 새 DB에 아직 agent 행이 없으면 seedPrompts가 최신 기본값을 바로 seed하므로 이 마이그레이션 불필요
	}
	tmpl := agent.BuiltinPromptSeeds()["mainagent"]
	if tmpl == "" {
		return
	}
	// 신규 DB의 seedPrompts에 최신 기본값 seed 완료 → 현재 버전이 코드 기본값과 동일하므로 중복 버전을 추가할 필요 없음.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] mainagent 프롬프트를 새 기본값으로 재설정 실패: %v", err)
		return
	}
	log.Printf("[prompts] mainagent 프롬프트에 새 기본 버전을 추가함(목표 달성 후 되물어 목표 생성 포함, 일회성)")
}

// reseedPlannerPrompt planner 프롬프트를 [현재 코드 기본값]으로 갱신】——기본 본문을 간소화 리팩터링하고 「절제」를 ~로 격하
// 중복 제거만, '깊이가 커버리지보다 우선', '하드 바텀라인: 목표 미달성이고 실행 중 의도가 없으면 반드시 산출해야 함' 추가, 부정 결론 재검토에 상한 추가.
// 기본값에 실질적 변경이 있을 때마다 아래 flag(현재 v2)를 bump 하여 기존 구 DB 를 한 번 더 갱신. SeedPromptIfEmpty 는 최초 삽입만 하므로 구 DB 의 기존 버전은 받지 못하여 버전 관리 사용
// 【새 버전 추가】 후 그쪽으로 전환(ResetPromptToDefault), 구 버전은 이력에 그대로 보존, 사용자가 커스터마이즈했다면 버전 기록에서
// 복구. settings flag 가드 → 한 번만 수행. 완전 새 DB는 처리 불필요(SeedPromptIfEmpty가 이미 최신 기본값 seed함). 다음과
// reseedGoalsPrompt 완전히 동형.
func (s *Server) reseedPlannerPrompt() {
	const flag = "planner_prompt_compact_realistic_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 무관하게 한 번만 시도
	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		return // 완전히 새 DB에 아직 agent 행이 없으면 seedPrompts가 최신 기본값을 바로 seed하므로 이 마이그레이션 불필요
	}
	tmpl := agent.BuiltinPromptSeeds()["planner"]
	if tmpl == "" {
		return
	}
	// 신규 DB의 seedPrompts에 최신 기본값 seed 완료 → 현재 버전이 코드 기본값과 동일하므로 중복 버전을 추가할 필요 없음.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] planner 프롬프트를 새 기본값으로 재설정 실패: %v", err)
		return
	}
	log.Printf("[prompts] planner 프롬프트에 새 기본 버전 추가(간결 리팩터+절제된 다운그레이드 중복 제거+깊이 우선+부정 재검증 상한, 일회성))")
}

// reseedWorkerPrompt worker 프롬프트를 【현재 코드 기본값】으로 갱신】——기본 본문 record_fact 절에서 '부정 유형 결론' ...을 삭제함
// 관찰 + 탐색적 해석」 전체 문장을 작성하고, confidence(observed/inferred)와 「이 의도의 수단을 소진했는지」를 디커플링(이들은 플래너를 오도하기 쉬움),
// 동시에 facts 배열을 건별로 「서로 완전 독립, 병합 불가」한 극소수 예외로 조임. bump flag 를 v3 로 올려 기존 구 DB 를 한 번 더 갱신.
// SeedPromptIfEmpty 최초 삽입 전용, 구 DB 에 이미 있는 버전은 받지 못하므로 버전 관리로 【새 버전 추가】 후 전환, 구 버전은 이력에 보존되어 복구 가능.
// settings flag 가드 → 한 번만 수행. 완전히 새 DB는 처리 불필요. reseedGoalsPrompt와 완전히 동형.
func (s *Server) reseedWorkerPrompt() {
	const flag = "worker_prompt_compact_v4"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 무관하게 한 번만 시도
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || a == nil {
		return // 완전히 새 DB에 아직 agent 행이 없으면 seedPrompts가 최신 기본값을 바로 seed하므로 이 마이그레이션 불필요
	}
	tmpl := agent.BuiltinPromptSeeds()["worker"]
	if tmpl == "" {
		return
	}
	// 신규 DB의 seedPrompts에 최신 기본값 seed 완료 → 현재 버전이 코드 기본값과 동일하므로 중복 버전을 추가할 필요 없음.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] worker 프롬프트를 새 기본값으로 재설정 실패: %v", err)
		return
	}
	log.Printf("[prompts] worker 프롬프트에 새 기본 버전 추가(컨텍스트 조회 단계를 list_assets/list_findings로 수렴, list_facts/node_detail/asset_neighbors 제거, 일회성))")
}

// reseedAllPromptsKorean one-shot: 모든 내장 에이전트의 DB 프롬프트를 현재 코드 기본값
// (중국어→한국어 번역 완료본)으로 덮어쓴다. 위의 개별 reseed들은 특정 에이전트만 다루므로,
// 번역 이전에 시드된 기존 DB의 agent_prompts 전체에 한국어 현지화를 반영하기 위함이다.
// 사용자가 직접 수정한 프롬프트도 덮어쓴다(소유자가 재시드에 동의함; 이전 버전은 버전 이력에 남음).
func (s *Server) reseedAllPromptsKorean() {
	const flag = "prompts_korean_localization_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	for key, tmpl := range agent.BuiltinPromptSeeds() {
		if tmpl == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue // 완전히 새 DB면 seedPrompts가 이미 최신(한국어) 기본값을 시드함
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue // 이미 현재 코드 기본값과 동일
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] %s 한국어 기본값 재시드 실패: %v", key, err)
			continue
		}
		log.Printf("[prompts] %s 프롬프트를 한국어 기본값으로 재시드함(일회성)", key)
	}
}

// reseedAllPromptsPunctuation one-shot: 모든 내장 에이전트의 DB 프롬프트를 현재 코드
// 기본값(전각 부호 。，、；：（）를 ASCII 로 정리한 본)으로 다시 덮어쓴다. 저장된 값이 현재
// 코드 기본값과 다른 에이전트만 대상이며, 사용자가 직접 수정한 프롬프트도 덮어쓴다(소유자가
// 재시드에 동의함; 이전 버전은 버전 이력에 남음).
func (s *Server) reseedAllPromptsPunctuation() {
	const flag = "prompts_punctuation_normalize_v2" // v1 은 내장 6종만 처리; v2 는 reporter·retester 포함
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	// 내장 6종 + 사전 설정 커스텀 agent(reporter·retester)까지 전부 현재 코드 기본값으로.
	seeds := agent.BuiltinPromptSeeds()
	seeds["reporter"] = agent.ReporterDefaultPrompt
	seeds["retester"] = agent.RetesterDefaultPrompt
	for key, tmpl := range seeds {
		if tmpl == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue // 완전히 새 DB면 seedPrompts가 이미 정리된 기본값을 시드함
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue // 이미 현재 코드 기본값과 동일
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] %s 부호 정리 재시드 실패: %v", key, err)
			continue
		}
		log.Printf("[prompts] %s 프롬프트를 부호 정리본으로 재시드함(일회성)", key)
	}
}

// reseedToolDescriptionsPunctuation one-shot: 모든 내장 시스템 도구의 description/schema 를
// 현재 코드 기본값으로 새로고침해, 저장된 전각 부호(。，、；：（）)를 ASCII 로 정리한다. 대상은
// pentest 도메인 도구(BuiltinToolSeeds)、트래픽 도구、오케스트레이션/플랫폼 도구、finding 재검증
// 도구다. RefreshToolDefaults 는 description+schema 만 갱신하므로 바인딩/활성 상태는 보존된다.
func (s *Server) reseedToolDescriptionsPunctuation() {
	const flag = "tool_descriptions_punctuation_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	refresh := func(key, desc string, schema json.RawMessage) {
		if err := s.m.pg.RefreshToolDefaults(key, desc, schema); err != nil {
			log.Printf("[tools] %s 부호 정리 새로고침 실패: %v", key, err)
		}
	}
	for _, sd := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(sd.Schema)
		refresh(sd.Key, sd.Desc, schema)
	}
	for _, t := range traffic.SeedToolMetas() {
		schema, _ := json.Marshal(t.InputSchema())
		refresh(t.Name(), t.Description(), schema)
	}
	tools := append(s.orchestrationTools(), s.platformTools()...)
	tools = append(tools, s.findingRetestTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		refresh(t.Name(), t.Description(), schema)
	}
	log.Printf("[tools] 모든 내장 도구 설명을 부호 정리본으로 새로고침(일회성)")
}

// reporterToolCallMessage 보고서를 쓰기 전에 반드시 무조건 get_finding_traffic을 한 번 읽도록 요구해야 함.
// 이 도구는 읽기 전용이고 '캡처 스위치에 의존하지 않음', 자동 바인딩이 켜졌든 꺼졌든 수동 바인딩된 증거를 읽을 수 있음. 만약 여기서
// 「자동 바인딩 활성화 시에만 읽음」으로 작성, 기본 꺼짐 설정에서는 reporter 가 전달하지 않음 evidence_version,
// SetFindingReportVersionByNodeID legacy 의미에 따라 -1 로 씀, 취약점 상세와 Markdown 내보내기
// 이후 「증거가 변경됨, 보고서 갱신 대기」가 상주하는데 UI 에 이를 지울 수 있는 진입점이 없음.
const reporterToolCallMessage = "방금 위에서 취약점 하나가 report_finding 으로 등록되었습니다. 반환된 JSON 의 finding_id(독립 취약점 레코드 ID)와 finding_node_id(탐색 노드 ID)를 읽고," +
	"먼저 get_finding_traffic(finding_id) 로 현재 증거 목록과 그 version 을 읽으세요(목록이 비어 있어도 정상이니 평소대로 보고서를 쓰세요);" +
	"운영 지침에서 자동 바인딩을 활성화했다면, 읽기 전에 이번 취약점의 트래픽을 먼저 확인하고 연관시키세요. 노드 상세는 finding_node_id 를 사용합니다." +
	"마지막으로 update_finding_report(finding_id=finding_node_id, report, evidence_version=실제로 읽은 version) 을 호출하여 저장하고," +
	"evidence_version 은 반드시 전달해야 하며, 그렇지 않으면 보고서가 영구적으로 갱신 대기로 표시됩니다. 두 가지 번호를 혼용하지 마세요."

// 구 버전 트리거 메시지(0.3.8 및 이전). 아직 그것과 글자 그대로 동일한 기록만 마이그레이션으로 덮어씀, 사용자가 변경한 것은 그대로 유지.
const reporterToolCallMessageV1 = "방금 위에서 취약점 하나가 report_finding 으로 등록되었습니다. 트리거 컨텍스트에서 finding_id" +
	"(도구가 반환한 \"finding recorded: <id>\" 안의 숫자)와 작업 id 를 꺼내어, 당신의 역할에 따라 해당 취약점의 상세 보고서를 작성하고," +
	"마지막으로 update_finding_report(finding_id, report) 을 호출하여 저장하세요."

// upgradeReporterTriggerMessage 기존 DB에서 여전히 기본 문구인 reporter 트리거 메시지를 새 버전으로 갱신.
// seedReporterAgent reporter_agent_seed_v1의 보호를 받으며 신규 agent 생성 시에만 트리거를 기록, 따라서
// 업그레이드된 DB 는 새 문구를 얻지 못함 —— 도구 schema 는 seedFindingTrafficTools 가 보완함
// evidence_version, 그러나 reporter 에게 그것을 쓰라고 알려주는 것이 없음. 일회성이며 변경되지 않은 문구만 덮어씀.
func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_evidence_version_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 한 번만 시도
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] 트리거 읽기 실패: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
			continue // 사용자가 변경했거나 finding 트리거가 아니면 건드리지 않음.
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] 트리거 메시지 업그레이드 실패: %v", err)
			return
		}
		log.Printf("[reporter] 트리거 메시지가 읽어서 되돌려 보내는 방식으로 업그레이드됨 evidence_version")
	}
}

// reporterAgentName·reporterAgentDescription 은 시드되는 reporter 에이전트의 표시 전용
// 라벨이다(한국어화). 에이전트의 두뇌(단락[A] agent.ReporterDefaultPrompt)는 모델 입력이고,
// 트리거 주입 메시지(reporterToolCallMessage)는 전면 한국어화 방침에 따라 번역되었다. 이 이름·설명은
// `agentDTO` 로 system/agents UI 에만 렌더되고(server_mgmt.go) 어떤 프롬프트·에이전트 선택에도
// 들어가지 않는 순수 UI 라벨이라 한국어화한다(BRIEF 사용자 노출 산출물 한국어화 범위). 트리거는
// report_finding 도구 호출 기반(OnToolCall·결정적)이라 reporter 는 key "reporter" 로 참조될 뿐
// 표시 이름으로 선택되지 않는다. 회귀 방어: reporter_seed_localized_test.go. [[F35]]
const reporterAgentName = "보고서 작성"
const reporterAgentDescription = "취약점 상세 보고서 작성: 취약점을 발견하면 자동으로 트리거되어, 증거와 실행 과정을 조회한 뒤 Markdown 보고서를 작성해 해당 취약점에 기록합니다."

// seedReporterAgent 하나를 사전 설정「보고서 작성」커스텀 agent(builtin=false, UI 에서 편집/삭제 가능):
// update_finding_report + 작업 조회 도구 바인딩, 그리고 'report_finding 호출 즉시 트리거'를 하나 부착
// 트리거 —— 취약점 하나를 등록할 때마다 이를 깨워 상세 리포트 작성. 일회성(settings flag 가드): 사용자가 삭제하면 재생성 안 함.
// 의존: orchestration 도구가 이미 본 함수 상단의 SeedTool에서 DB에 등록되어 바인딩 가능.
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 무관하게 한 번만 시도

	if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
		return // key 이미 점유됨(사용자가 수동 생성한 적 있음)——덮어쓰지 않음
	}
	a, err := s.m.pg.CreateAgent("reporter", reporterAgentName, reporterAgentDescription)
	if err != nil {
		log.Printf("[reporter] agent 생성 실패: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] seed prompt 실패: %v", err)
	}
	// 실행 정책 트리거: parallel + none —— 취약점 하나당 리포트 하나, 여러 finding이 동시에 각자 작성.
	// merge 반드시 none이어야 함: 그렇지 않으면(기본 all) 한 무더기의 finding이 한 번의 실행으로 병합되어 병렬의 의미가 없어짐.
	// maxParallel=5: 동시에 최대 5개 리포트 세션, 순간적으로 LLM 호출이 너무 많아지는 것 방지.
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] 트리거 실행 정책 설정 실패: %v", err)
	}
	// 그것이 필요로 하는 도구 바인딩: 보고서 쓰기 + 증거/실행 과정/상황 읽기.
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] 도구 바인딩 실패: %v", err)
	}
	// 트리거: report_finding 호출 시 발동(도구 반환 "finding recorded: <id>" 포함 finding_id,
	// 작업 id도 트리거 메시지에 있음).
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] 트리거 생성 실패: %v", err)
	}
	log.Printf("[reporter] 「%s」 agent + finding 트리거 사전 구성", reporterAgentName)
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] report_finding 기본 바인딩 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] report_finding 기본 바인딩 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] list_assets 기본 바인딩 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // worker→planner 기본 바인딩 토글
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] add_company_scope 기본 바인딩 실패: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] add_company_scope 바인딩 해제 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] %s worker에서 바인딩 해제 실패: %v", k, err)
			return // 오류 시 flag 미기록, 다음 시작 시 재시도
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: 추가 node_detail
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] 재조회/상세 도구 보조 바인딩 실패: %v", err)
		return // 오류 시 flag 미기록, 다음 시작 시 재시도
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3: 구 자산 도구명 교체, 추가 insert_assets/add_company_scope
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// 자산 도구: Auto가 플랫폼을 조작할 때 자주 자산 조회/등록, 회사 범위 관리 필요.
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] 기본 바인딩 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
