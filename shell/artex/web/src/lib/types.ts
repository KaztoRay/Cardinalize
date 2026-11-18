// Cardinalize domain model — types used across the UI.
// Derived from the functional spec (section 7: 핵심 데이터 형태).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

export interface Task {
  id: string;
  name?: string; // 선택적 작업 이름;빈 값/기본값=이름 없음, 표시 시 설명으로 폴백
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration calc)
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // 등록된 취약점 수(심각도별 구분)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // 자산 커버리지 기능 스위치(생성 시 결정, 기본 켜짐)); false=커버리지 미계산/미표시
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  category_id?: number | null; // 사전 설정 분류; null/기본값=없음
  intercept_rules?: AssetInterceptRuleInput[]; // 사전 설정된 태스크 레벨 차단/허용 규칙
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 귀속 회사 자산 id; 빈 값=미귀속
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 포스 디렉티드 '자산 커버리지 그래프'의 한 노드. key 유일: 자산="a:<id>", 회사="c:<id>",
// 자산 행이 없는 루트 도메인="r:<domain>". in_scope=false 은 연결선용으로만 쓰이는 회색 컨텍스트 노드.
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// 특정 자산이 본 작업 탐색 그래프에서 연결된 의도/사실/발견(커버리지 그래프 노드 드로어용).
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// 태스크 테스트 범위의 한 항목(커버리지 분모 + 인가 경계).
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // 백엔드가 JOIN companies 로 해석, 다만 kind=company 값 있음
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// 기업 추가 시 제출하는 구조화된 자산 범위 규칙.
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// 자산 범위 기록 결과. errors는 이번 제출의 유효하지 않은 행; warnings는 이번 제출과 무관,
// 다만 귀속 결과가 예상과 다른 기존 데이터 문제를 유발(예: ip 필드에 호스트명이 저장된 자산)).
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// 회사 자산 범위 규칙의 한 항목(귀속의 단일 진실 공급원).
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 일 때 값 있음
  net?: string; // kind=ip|cidr 일 때 값 있음
  value?: string; // kind=icp|keyword 일 때 백엔드가 직접 반환할 수 있음
  raw: string; // 원본 사용자 입력, 표시 및 되채움용
  reason?: string;
}

// 기업: type=company 의 자산 노드 + 아이콘 + 자산 카운트 + 자산 범위 규칙.
export interface Company {
  id: number;
  name: string;
  logo?: string; // 원격 아이콘 URL; 비어 있으면 프런트엔드가 이름 첫 글자 사용
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // 의도 소프트 삭제(state='deleted')시의 삭제 사유
}

// 브로드캐스트 보드 한 페이지: 생성 순서로 페이징된 노드 + 이 페이지가 관련된 엣지 + 엣지 반대편 노드(refs, id로 인덱싱),
// 이렇게 하면 각 알림이 '어디서 왔고 무엇을 산출했는지'를 명확히 전달하여 전체 그래프를 가져올 필요 없음.
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // 노드 id → 해당 노드가 앵커링한 자산(브로드캐스트 보드 펼침 시 함께 표시, 현재 페이지 노드와 그 이웃 포함).
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// 목표 관리 카드에 쓰는 목표(백엔드가 이미 payload를 분해함 text/vulnclass).
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 제약 관리 카드에서 쓰는 작업 제약(allow=허용 / deny=금지).
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// 취약점 처리 상태: 대기 / 처리 중 / 확인됨 / 처리됨 / 수정됨 / 오탐 / 무시 / 중복 / 위험 수용.
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// FindingAsset 한 취약점에 바인딩된 자산(백엔드에서 사전 렌더링됨 label).
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 독립 findings 테이블의 행 id, 상태 업데이트 핸들(작업 내 구 노드는 없을 수 있음)
  vulnclass: string;
  name?: string; // 취약점 이름;비어 있을 때 다음으로 폴백 표시 vulnclass
  severity: Severity;
  status: FindingStatus;
  summary: string;
  evidence: string;
  report?: string; // 상세 리포트(Markdown);상세 인터페이스만 반환, 목록은 비어 있음
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
  worker?: string; // 발견을 만든 워커; "source-review" = 오픈소스 소스리뷰 발견
  source_repo?: string; // 소스리뷰 발견이 발견된 레포 URL(worker=source-review)
  source_location?: string; // 소스리뷰 발견 위치 file:line
  // 제출 적합성 triage(평가된 경우만)
  dup_risk?: "high" | "medium" | "low";
  dup_score?: number;
  na_risk?: "high" | "medium" | "low";
  verdict?: "submit" | "review" | "skip";
}

// FindingsPage 발견 목록의 서버 측 페이지네이션 응답.
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // 선택적 작업 이름;빈 값/기본값=이름 없음
  task_description: string;
  task_status: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 발견 전체 테이블 집계(통계 카드 + 취약점 유형 드롭다운), 서버에서 계산, 페이지네이션 영향 없음.
export interface FindingStats {
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption 발견 페이지 「태스크별」 필터 드롭다운의 한 항목: 취약점이 있는 태스크(설명이 비면 태스크 삭제됨을 의미,
// 프론트엔드가 id 로 폴백 표시)와 그 취약점 건수.
export interface FindingTaskOption {
  id: string | number;
  name?: string; // 선택적 작업 이름;빈 값/기본값=이름 없음
  description: string;
  count: number;
}

// FindingQuery 발견 목록의 페이지/필터/정렬 파라미터.
// 버그바운티 제출: compose가 돌려주는 제출 초안(제목·심각도·영향·본문·PoC)
export interface SubmissionDraft {
  title: string;
  severity_rating: "none" | "low" | "medium" | "high" | "critical";
  impact: string;
  vulnerability_information: string;
  poc: string;
}
// 실제 제출 요청 본문
export interface SubmissionSubmitBody {
  platform: "hackerone" | "bugcrowd" | "intigriti" | "kisa";
  handle: string;
  title: string;
  severity_rating: string;
  impact: string;
  vulnerability_information: string;
  structured_scope_id?: number; // HackerOne 대상 자산(필수인 프로그램용)
}
// HackerOne 프로그램의 제출 가능 자산(structured scope)
export interface HackerOneScope {
  id: number;
  identifier: string;
  eligible: boolean;
}
// 발견의 중복(duplicate) 위험 평가 결과
export interface DupRiskResult {
  assessed?: boolean;
  risk?: "high" | "medium" | "low"; // = dup_risk alias
  score?: number; // 0..100, 높을수록 중복 가능성↑
  dup_risk?: "high" | "medium" | "low";
  na_risk?: "high" | "medium" | "low";
  verdict?: "submit" | "review" | "skip";
  reasons?: string[];
  novelty_tips?: string[];
}
// 저장된 제출 이력 한 건
export interface FindingSubmission {
  id: number;
  finding_id: number;
  platform: string;
  handle: string;
  report_id: string;
  report_url: string;
  status: string; // submitted | failed
  detail: string;
  created_at: string;
}

export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // 작업 id;"all"/비어 있음 = 작업 기준으로 필터링 안 함
  query?: string;
  sort?: "severity" | "time";
  // 자산 트리 노드 key;노드 하나 선택 = 그것의 전체 서브트리 선택. 비움 = 자산 기준으로 필터링하지 않음.
  assetScope?: string;
  // 발견 출처: "source" = 오픈소스 소스리뷰만, "engine" = 소스리뷰 제외. 비움 = 전체.
  source?: "source" | "engine";
  // 제출 적합성: "worthy" = skip 판정 숨김(제출 가치만), "skip" = skip만. 비움 = 전체.
  triage?: "worthy" | "skip";
}

// ---- Findings by asset (자산 뷰) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 자산 트리의 한 노드. key 형식은 a:<id>(자산), c:<id>(기업),
// r:<domain>(DB 에 자산 행이 없는 루트 도메인),__none__(연결된 자산 없음).
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 해당 자산에 직접 연결된 발견 수
  total: number; // 자손 포함, 발견 기준 중복 제거
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET 백엔드 db.FindingUnassignedAsset에 대응.
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment 한 번 업로드된 파일: path는 해당 세션/작업 작업 디렉터리 기준 상대 경로(즉 agent의 CWD).
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 절대 경로(scope=staging 임시 저장 업로드 시 반환;작업 생성 전에 설명에 기입)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 스케줄링, 커스텀만 agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // 예약: N 초마다(0=비정기)
  on_finding: boolean; // 임의 작업에서 finding 발견 시 트리거
  on_goal_met: boolean; // 임의의 작업이 목표를 달성하면 트리거
  on_task_timeout: boolean; // 임의 태스크 타임아웃 시 트리거
  on_tool_call: boolean; // 선택된 도구가 호출(실행 완료)될 때 트리거
  on_task_create: boolean; // 임의의 작업이 생성될 때 트리거
  interval_message: string; // 각 트리거 조건의 독립적인 사용자 메시지
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call 선택된 도구 key(최소 하나)
  last_fire?: string;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// 일괄 분류 변경의 작업별 결과. 실패는 작업이 이미 삭제된 경우뿐이며, 분류 자체의 쓰기는 원자적임.
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
export interface Settings {
  traffic_capture: boolean;
  agent_traffic_binding: boolean; // Agent 트래픽 증거 자동 바인딩, 기본 꺼짐; 수동 바인딩에는 영향 없음
  llm_record: boolean; // LLM 녹화 스위치(기본 꺼짐); 끄면 어떤 LLM 호출도 기록 안 함
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  // 독립 아웃바운드 프록시(http/https/socks5), 검색 엔드포인트 접근용; 트래픽을 기록하는 MITM 프록시와 무관. 빈 값=직접 연결.
  web_search_proxy?: string;
  // 전역 아웃바운드 프록시(http/https/socks5, user:pass 가능), 모든 대상 트래픽이 이를 경유. 트래픽 캡처 활성화 시 역할
  // MITM 상위; 캡처를 끌 때 agent의 bash/WebFetch에 직접 주입. 빈 값=직접 연결.
  global_proxy?: string;
  python_interpreter?: string; // 커스텀 스크립트 도구의 python 인터프리터 경로(비면=런타임 감지)
  workers?: number; // 동시 작업 agent 수(기본값 3); 이후 시작되는 작업에 적용
  // 작업 동시 실행 상한: 동시에 '실행 중'인 작업 수 상한. 끄기=제한 없음;활성화 시 신규 태스크가 상한을 초과하면 대기열에 넣고, 빈 자리가 생기면 자동 시작.
  task_concurrency_enabled?: boolean; // 기본값 false
  task_concurrency_limit?: number; // 켠 후 기본 5
  // LLM 폴링(페일오버). 기본 꺼짐; 켜면 「모델 미지정」 agent 가 현재 구성에서 사용 불가
  // (잔액 부족/key 무효/레이트 리밋/서비스 이상 시 자동으로 다음 설정으로 전환.
  llm_pool_enabled?: boolean; // 기본값 false
  // 지정 설정이 바인딩된 agent/작업 실패 시 폴링 체인으로 폴백할지 여부. 기본값 false = 바인딩 시 전용.
  llm_pool_bind_fallback?: boolean;
  // 작업 제약 주입 범위(기본값 모두 켜짐): 작업의 allow/deny 제약을 해당 agent의 시스템 프롬프트에 결합.
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // 실험 기능: noa 모델 기반 컨텍스트 압축(기본 꺼짐). 켜면 플랫폼에 연결된 네 종류 agent(planner/
  // worker/메인 agent/대화)의 컨텍스트 압축을 noa 가 맡아 내장 기능을 대체 compaction;run 마다 한 번 읽음, 에 대해
  // 이후 시작되는 run 에 적용.
  noa_compaction?: boolean;
  // ---- 취약점 IM 푸시(채널 자체는 독립 리소스, 참조 /api/notify/*, 여기에는 세 가지 전역 설정만 있음)----
  notify_enabled?: boolean; // 푸시 마스터 스위치, 기본 켜짐; 유지보수 기간에 원클릭 긴급 차단용
  notify_public_base_url?: string; // 취약점 상세 백링크의 외부 접근 주소; 비움=메시지에 역링크 미포함
  notify_digest_interval_min?: number; // 요약 모드 주기(분), 기본값 30
}

// ---- 취약점 IM 푸시 ----

// NotificationFilter 채널의 필터 조건, 필드는 모두 선택적이며, 생략 시 필터링 안 함.
// 백엔드는 모든 필드에 검증을 하지 않음: 설정이 비정상이면 「적중」으로 처리(과다 전송이 누락보다 나음).
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 비어 있음=제한 없음; 비어 있지 않으면 취약점이 속한 작업과 교집합 필요
  asset_ids?: number[]; // 비어 있음=제한 없음; 비어있지 않으면 취약점 앵커 자산과 교집합 요구
  vulnclass_include?: string[]; // 비어 있음=전부 수신; 비어 있지 않으면 취약점 유형이 키워드 중 하나와 일치해야 함(대소문자 무시 부분 문자열)
  vulnclass_exclude?: string[]; // 키워드 중 하나라도 일치하면 제외(제외가 포함보다 우선)
  on_status_change?: boolean; // 취약점 처리 상태 변경 이벤트도 수신할지 여부
}

// NotificationChannel 하나의 채널 인스턴스. config의 필드는 kind에 따라 다름,
// 그리고 자격증명 필드는 읽을 때 ...로 대체됨 "__masked__" 로 시작하는 마스킹 값——그대로 반환하면 「변경 안 함」을 의미」.
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 백엔드가 채널 유형별로 제공, 프런트엔드가 이에 따라 비밀번호 입력창과 「비워두면 변경 안 함」 안내 렌더링,
  // 어떤 채널 지식도 하드코딩하지 않음.
  secret_keys: string[];
}

// NotificationKind /api/notify/meta가 반환하는 채널 유형 메타데이터.
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 하나의 전송 기록, 전송 이력 및 실패 재전송에 사용.
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface OllamaRemoteOptions {
  auth_mode?: "none" | "bearer";
  max_concurrent?: number;
  queue_timeout_seconds?: number;
  request_timeout_seconds?: number;
}
export interface OllamaStatus {
  checked_at: string;
  reachable: boolean;
  model_available: boolean;
  model_loaded: boolean;
  running_known: boolean;
  context_tokens?: number;
  models: string[];
}
export interface LLMProfile {
  ollama_remote?: OllamaRemoteOptions;
  id: string;
  name: string;
  format:
    | "openai"
    | "anthropic"
    | "openai-responses"
    | "ollama"
    | "ollama-remote"
    | "bedrock"
    | "bedrock-converse"
    | "orcarouter"
    | "bedrock-marketplace";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // 사고(thinking) 스위치(thinking.type): ""=전송 안 함(기본값) | "disabled"=끄기 | "enabled"=활성화
  thinking_type?: string;
  // 사고 강도: ""=전송 안 함(기본값) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  // OpenAI Responses API access_programs.cyber. Empty = omit the field.
  cyber_access_program?: "" | "standard" | "daybreak_blue" | "daybreak_red";
  is_default: boolean;
  // 폴링 순위: 클수록 먼저 선택됨. 활성 구성은 항상 체인 맨 앞이며 이 값과 무관.
  priority?: number;
  // true = 페일오버 대상으로 삼지 않음(여전히 agent/작업이 명시적으로 바인딩하여 사용 가능).
  pool_exclude?: boolean;
  // true(기본값)= 스트리밍(SSE) | false = 참·비스트리밍(stream:false, 한 번에 반환).
  streaming?: boolean;
  // 단일 응답의 출력 상한(token). 0 = 해당 필드를 전송하지 않고 서버 기본값으로 결정.
  // context_window_k와 구분 주의: 후자는 모델 총 용량으로, 로컬에서 압축 임계값에만 사용.
  max_tokens?: number;
  // 상한에 어떤 요청 필드 이름을 쓸지, 만 format="openai" 의미 있음:
  // ""=max_tokens(기본값) | "max_completion_tokens"(OpenAI 추론 모델은 이것만 인식)
  max_tokens_field?: string;
  // Bedrock Marketplace InvokeModel text adapter: response/request schema and prompt wrapper.
  invoke_schema?: "tgi" | "deepseek";
  prompt_style?: "raw" | "deepseek" | "qwen" | "llama";
  // 커스텀 세션 헤더명: 비어있지 않으면 매 요청에 해당 HTTP 헤더 포함, 헤더 값=현재 세션/의도의 session id.
  // ""=미전송. session-id 헤더 기반 프롬프트 캐싱/스티키 라우팅 게이트웨이용.
  session_header_key?: string;
  // 이 설정의 재시도 오버라이드(연결 수립/빈 응답/동일 provider 안전 윈도우). 비워두거나 전부 0 = 전역 정책을 따름.
  retry?: LLMRetryOverride;
}

// ---- LLM 재시도 정책 ----
// 한 레이어 재시도의 두 노브. 둘 다「0 = 미설정」:
//   attempts    0=기본 횟수 사용 | -1=해당 계층 재시도 비활성화 | >0=재시도 횟수
//   interval_ms 0=기본 지수 백오프 사용 | >0=이 고정 밀리초 간격으로 변경
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 단일 LLM 구성이 재정의할 수 있는 3개 계층(모두 「엔드포인트를 따르는」 재시도).
export interface LLMRetryOverride {
  connect: LLMRetryRule; // 연결 수립 재시도: 연결 리셋/타임아웃/429/5xx, 스트림 시작 전
  empty: LLMRetryRule; // 빈 응답 재시도: 완료되었으나 아무 내용 없음(openai 형식만)
  stream: LLMRetryRule; // 동일 provider 안전 윈도 재시도: 출력 전달 전 스트림 중단 재생
}

// 전역 정책 = 위 세 레이어의 기본값 + 전역만 있는 두 레이어:
//   breaker 라운드로빈 서킷 브레이커(attempts=연속 몇 차례 일시적 실패 시 서킷 차단, interval_ms=고정 쿨다운 시간)
//   intent  의도 재실행(worker 가 model_error 로 종료된 후 의도 전체 재실행)
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM 폴링(장애 조치)----
// 폴링 체인 내 설정의 위치와 건강 상태. state:
//   ok       정상
//   degraded 연속 실패가 있으나 서킷 차단 임계치 미도달
//   tripped  서킷 차단됨, 쿨다운 기간 내 건너뜀(cooldown_secs는 남은 초 수)
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 현재 활성 설정인지 여부(항상 체인 선두)
  excluded: boolean; // pool_exclude: 폴링에 참여하지 않음
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // 내장은 goals/planner/mainagent/worker; 커스텀은 사용자 정의 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 바인딩된 LLM 설정; null/absent = 작업/세션/전역 따름
  max_turns?: number; // 0 = 무제한
  run_seconds?: number; // worker 1회 실행 월클록 상한(초); 0 = 무제한
  web_search?: boolean; // 네트워크 검색 활성화 여부(시스템 전역 스위치로 게이팅됨)
  interactive_shell?: boolean; // 대화형 shell 활성화 여부(영속 PTY 세션 도구군)
  // P3 트리거 후 처리 정책(커스텀 agent 에서만 의미 있음)
  trigger_run_mode?: "serial" | "parallel"; // 직렬 큐잉 / 트리거마다 각각 세션 하나씩 동시 실행
  trigger_merge_mode?: "by_task" | "all" | "none"; // serial 만: 동일 태스크 병합 / 전체 병합 / 병합 안 함
  trigger_max_parallel?: number; // parallel 전용: agent 당 동시 실행 상한; 0=제한 없음
  // 바인딩 개수(목록 인터페이스만 반환): 노출 MCP / 노출 Skill / 바인딩 도구
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 바인딩 가능한 LLM 설정 후보('기본 모델' 드롭다운용); 현재 바인딩은 다음 참조 agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // 저장된 마무리 프롬프트(빈 값=내장 기본값 사용)
  wrapup_default?: string; // 내장 기본 마무리 프롬프트(플레이스홀더/기본값 복원)
  wrapup_max_turns?: number; // 저장된 마무리 라운드 수(0=내장 기본값 사용)
  wrapup_max_turns_default?: number; // 내장 기본 마무리 라운드 수(제공용) "0=기본값N" 힌트)
  // 태스크 단위 타임아웃 마무리 문구(한정) worker/planner, task_timeout_wrapup_supported=true 일 때만 해당 섹션 표시)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // 호출 통계(skill_usage 원장). 한 번도 호출된 적 없는 skill: calls=0, last_used 기본값.
  calls: number;
  tasks: number; // 이를 로드한 태스크 수(chat 세션은 집계 제외)
  usage_agents: string[]; // 이것을 로드한 적 있는 agent key
  last_used?: string;
}

// SkillCall 1회 Skill() 호출(단일 skill 의 최근 호출 목록).
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 비작업 시나리오(대화 세션)
  session_id: string;
  args_len: number;
}

// MissingSkill 지목되었으나 존재하지 않는 skill —— "쓰려 하지만 없음"의 공백.
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (내장 도구 목록) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // 커스텀 도구 유형
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // 커스텀 도구 실행 규격(kind!=builtin)
  deferred?: boolean; // schema 지연(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules(자산 차단: 전역 블랙리스트) ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action 작업 수준 규칙에만 사용: block=차단(테스트 금지) allow=허용(화이트리스트).
export type AssetInterceptAction = "block" | "allow";

// 작업 수준 자산 차단/허용 규칙의 입력 항목(작업 생성, 작업 상세 편집에서 사용).
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // 전역 규칙은 이 필드 없음(항상 차단); 작업 단위 규칙은 구분 block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // 규칙 message 또는 모델 판정 사유(모델 판정은 다음 포함 [모델] 접두사)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: 모델 폴백 승인(차단 규칙이 하나도 적중하지 않을 때만 모델이 판단)의 전역 설정.
export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = 활성/기본 설정 추종
  prompt: string; // 판정 프롬프트;GET 미설정 시 백엔드가 내장 템플릿 전문을 채워 넣음
  timeout_seconds: number; // 모델 호출 타임아웃
  fail_action: "allow" | "ask" | "deny"; // 모델 오류/타임아웃/파싱 불가 시의 폴백
  ask_timeout_seconds: number; // 모델이 ask 로 판정해 사람에게 넘긴 뒤 승인 대기 타임아웃
  ask_timeout_action: "allow" | "deny"; // 승인 타임아웃 후의 기본 동작
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "unknown";
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ── 자산 동기화 (ScopeSentry 데이터 소스) ──────────────────────────────────────────────
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 개별 도구의 호출 통계(/commands/stats); errors는 그중 실패 횟수.
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 실제 송수신한 HTTP 원문: 요청은 buildBody()가 보낸 전체 body(도구 포함)
  // schema), 응답은 원본 SSE 프레임. 위의 request_body/response_body는 정규화된 뷰,
  // 도구 schema와 tool_use 블록을 버림. 구 기록은 비어 있음.
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

/** GET /api/update/check —— 현재 버전과 GitHub 최신 정식 버전의 비교 결과. */
export interface UpdateCheck {
  /** 현재 실행 중인 버전; 개발 빌드는 "dev" 또는 git describe 의 접미사 형식. */
  current: string;
  /** 실행 형태. docker에서 교체는 컨테이너 쓰기 가능 레이어에만 적용, 컨테이너 재생성 시 이미지 버전으로 되돌아감. */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 롤백 가능한 이전 버전이 존재하는지 여부(artex.old). */
  has_backup: boolean;
  /** 이번 시작 시 자가 업데이트 부트스트랩 결과(교체 실패 / 롤백됨 등), 아무 일 없으면 비움. */
  boot_notice?: string;
  rolled_back?: boolean;
  /** GitHub 조회 실패 시 원인을 제공하며, 이때 아래 필드는 모두 값이 없음. */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** 현재 플랫폼에 해당하는 릴리스 패키지명, 그리고 해당 Release가 실제로 그것을 포함하는지. */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** 양쪽 버전 번호가 비교 가능한지; 개발 빌드는 false 이며, 이때 원클릭 업데이트 비활성화. */
  comparable?: boolean;
  /** comparable false 일 때의 설명. */
  reason?: string;
}

/** /api/update/stream 푸시되는 업데이트 진행 상황 한 건. */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** 다운로드 단계에서만 의미 있음(0-100); 나머지 단계는 -1. */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

// Cardinalize 구독 게이트웨이 상태(GET /api/subscription/status)
export interface SubscriptionProviderState {
  authenticated: boolean;
  scope?: string | null;
  account_id?: string | null;
  expires_at?: number | null;
}
export interface SubscriptionStatus {
  base_url: string;
  endpoints: {
    claude: { format: string; base_url: string };
    chatgpt: { format: string; base_url: string };
  };
  providers: {
    claude: SubscriptionProviderState;
    chatgpt: SubscriptionProviderState;
  };
  models: { claude: string[]; chatgpt: string[] };
}

// Cardinalize 위협 인텔리전스 상태(GET /api/intel/status)
export interface IntelStatus {
  enabled: boolean;
  refreshing?: boolean;
  last_refresh?: string;
  last_error?: string;
  cve?: { count: number; high_water?: string };
  cwe?: { count: number; version?: string; last_sync?: string };
  kev?: { count: number; version?: string; released?: string };
}

// Cardinalize 검증기 벤치마크(GET /api/cardinalize/benchmark)
export interface BenchmarkCase {
  name: string;
  kind: string;
  vulnerable: boolean;
  confirmed: boolean;
  outcome: "TP" | "FP" | "TN" | "FN";
  ms: number;
}
export interface BenchmarkStatus {
  running: boolean;
  ran_at?: string;
  last_error?: string;
  summary?: {
    cases: number;
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    detection_rate: number;
    false_positive_rate: number;
    precision: number;
  };
  cases?: BenchmarkCase[];
  markdown?: string;
}

// Cardinalize 발견 검증 판정(POST /api/exploration/findings/{id}/verify)
export interface FindingVerdict {
  finding_id: string;
  kind: string;
  target: string;
  param: string;
  status: "confirmed" | "plausible" | "refuted" | "unverified";
  confidence: number;
  reproductions: number;
  detail: string;
  evidence?: { id: string; kind: string; summary: string }[];
  verified_at: string;
}

// Cardinalize 모델 역할(탐지/검증) + 소스 코드 점검.
// 역할은 LLM 페이지에서 이미 연결한 프로필을 가리킴(직접 입력이 아님); 0 = 미선택(활성 프로필로 폴백).
export interface CardinalizeModelRoles {
  detection_profile_id: number;
  verification_profile_id: number;
}
// 버그바운티 프로그램 정책(LLM이 URL/본문에서 추출)
export interface BountyProgram {
  platform: string;
  name: string;
  handle: string;
  in_scope: string[];
  out_of_scope: string[];
  prohibitions: string[];
  rate_limit: string;
  test_accounts_only: boolean;
  policy_summary: string;
  notes: string[];
}
export interface CodeFinding {
  file: string;
  line: number;
  vuln_class: string;
  cwe?: string;
  severity: string;
  title: string;
  description: string;
  snippet?: string;
  status: string; // confirmed | refuted | uncertain | unverified
  verifier_note?: string;
}
export interface CodeReviewStatus {
  running: boolean;
  source?: string;
  ran_at?: string;
  last_error?: string;
  persisted?: number; // 취약점 목록에 저장된 소스리뷰 취약점 수
  result?: {
    source: string;
    files_scanned: number;
    findings: CodeFinding[];
    confirmed: number;
    refuted: number;
    uncertain: number;
    errors?: string[];
  };
}
