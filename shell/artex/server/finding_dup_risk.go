package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Finding submission-triage: the LLM rates how likely a finding is a DUPLICATE
// (already reported) AND how likely a program will treat it as N/A (informational /
// by-design / no-impact / out-of-scope), then gives a verdict (submit | review |
// skip) so the operator filters out findings that will just be rejected.

const dupRiskSystemPrompt = `너는 버그바운티 제출 적합성(triage) 평가자다. 주어진 취약점에 대해 (1) 이미 다른 연구자가 신고한 중복(duplicate)일 가능성, (2) 프로그램이 N/A·정보성·by-design·무영향·범위밖으로 보고 수용하지 않을 가능성을 평가하고 최종 제출 판정을 내린다.
[중복(dup) 고려] 흔한 유형(XSS/open redirect/보안헤더 누락/clickjacking/CSRF/정보노출)↑, 표면적·저난도·스캐너로 쉽게 찾음↑, 유명·대형 프로그램↑, 고유 공격체인·비자명 전제·로직결함·인증/권한 우회↓.
[N/A(비수용) 고려] 영향 미입증 정보성(버전·배너 노출, 헤더 누락 단독), self-XSS, 세션 없는 비민감 CSRF, 레이트리밋 부재, best-practice 권고, by-design 동작, 재현 불가, 범위밖 성격, 이론적·실제 영향 없음 → N/A 위험↑.
[판정 verdict]
- skip: 중복 위험 high 이거나 N/A 위험 high (제출해도 거절 가능성 큼)
- review: 애매(사람 검토 필요)
- submit: 중복 low + 실제 영향이 입증된 유효 취약점
STRICT JSON 하나만 출력한다(코드펜스·설명 금지):
{"dup_risk":"high|medium|low","dup_score":<0-100 정수>,"na_risk":"high|medium|low","verdict":"submit|review|skip","reasons":["간결한 근거"],"novelty_tips":["중복 회피/신규성 팁"]}
원칙: 제공된 정보에 근거해서만 평가하고 억측하지 않는다. JSON 외 텍스트를 절대 출력하지 않는다.`

// dupRiskAssessment is the structured triage result the LLM returns.
type dupRiskAssessment struct {
	DupRisk     string   `json:"dup_risk"`
	DupScore    int      `json:"dup_score"`
	NaRisk      string   `json:"na_risk"`
	Verdict     string   `json:"verdict"`
	Reasons     []string `json:"reasons"`
	NoveltyTips []string `json:"novelty_tips"`
}

func normRiskLevel(r string) string {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "high":
		return "high"
	case "low":
		return "low"
	default:
		return "medium"
	}
}

func normVerdict(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "submit":
		return "submit"
	case "skip":
		return "skip"
	default:
		return "review"
	}
}

// assessFindingTriage runs the LLM triage for one finding on the given profile and
// stores it. Returns the parsed assessment.
func (s *Server) assessFindingTriage(ctx context.Context, f *db.DBFinding, profID int64) (*dupRiskAssessment, error) {
	var b strings.Builder
	title := strings.TrimSpace(f.Name)
	if title == "" {
		title = f.VulnClass
	}
	fmt.Fprintf(&b, "취약점: %s\n분류(vulnclass): %s\n심각도: %s\n", title, f.VulnClass, f.Severity)
	if strings.TrimSpace(f.Summary) != "" {
		fmt.Fprintf(&b, "\n요약:\n%s\n", clip(f.Summary, 2500))
	}
	if strings.TrimSpace(f.Evidence) != "" {
		fmt.Fprintf(&b, "\n증거(요청/응답·관찰):\n%s\n", clip(f.Evidence, 5000))
	}
	raw, err := s.profileCompleter(profID)(ctx, dupRiskSystemPrompt, b.String())
	if err != nil {
		return nil, err
	}
	var a dupRiskAssessment
	if err := json.Unmarshal([]byte(extractJSONObjectStr(raw)), &a); err != nil {
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("모델이 평가를 거부했거나 빈 응답을 반환했습니다")
		}
		return nil, fmt.Errorf("LLM이 평가 JSON을 반환하지 않았습니다")
	}
	a.DupRisk = normRiskLevel(a.DupRisk)
	a.NaRisk = normRiskLevel(a.NaRisk)
	a.Verdict = normVerdict(a.Verdict)
	if a.DupScore < 0 {
		a.DupScore = 0
	}
	if a.DupScore > 100 {
		a.DupScore = 100
	}
	// Safety net: a high dup OR N/A risk always downgrades to skip even if the model
	// said otherwise.
	if a.DupRisk == "high" || a.NaRisk == "high" {
		a.Verdict = "skip"
	}
	rationale, _ := json.Marshal(map[string]any{"reasons": a.Reasons, "novelty_tips": a.NoveltyTips})
	if err := s.m.pg.SetFindingDupRisk(ctx, f.ID, a.DupRisk, a.DupScore, a.NaRisk, a.Verdict, string(rationale)); err != nil {
		return nil, err
	}
	return &a, nil
}

func dupRiskJSON(a *dupRiskAssessment) map[string]any {
	return map[string]any{
		"assessed": true,
		"risk":     a.DupRisk, // backward-compat alias
		"score":    a.DupScore,
		"dup_risk": a.DupRisk, "na_risk": a.NaRisk, "verdict": a.Verdict,
		"reasons": a.Reasons, "novelty_tips": a.NoveltyTips,
	}
}

// cardinalizeAssessDupRisk triages one finding with the active LLM.
func (s *Server) cardinalizeAssessDupRisk(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	profID := s.activeProfileID()
	if !s.validProfileID(profID) {
		writeErr(w, 400, "먼저 LLM 설정에서 모델을 연결하고 활성화해 주세요")
		return
	}
	a, err := s.assessFindingTriage(r.Context(), f, profID)
	if err != nil {
		writeErr(w, 502, "제출 적합성 평가 실패: "+err.Error())
		return
	}
	writeJSON(w, 200, dupRiskJSON(a))
}

// cardinalizeTriageAll assesses every actionable, not-yet-dismissed finding in the
// background (the "제출 적합성 일괄 평가" button). Runs sequentially to respect the
// provider rate limit; results land in finding_dup_risk as each completes.
func (s *Server) cardinalizeTriageAll(w http.ResponseWriter, r *http.Request) {
	profID := s.activeProfileID()
	if !s.validProfileID(profID) {
		writeErr(w, 400, "먼저 LLM 설정에서 모델을 연결하고 활성화해 주세요")
		return
	}
	findings, err := s.m.pg.ListFindings(2000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var todo []*db.DBFinding
	for _, f := range findings {
		switch f.Status {
		case db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate:
			continue
		}
		todo = append(todo, f)
	}
	const maxPerRun = 300
	if len(todo) > maxPerRun {
		todo = todo[:maxPerRun]
	}
	go func(items []*db.DBFinding) {
		for _, f := range items {
			if s.ctx.Err() != nil {
				return
			}
			_, _ = s.assessFindingTriage(s.ctx, f, profID)
		}
	}(todo)
	writeJSON(w, http.StatusAccepted, map[string]any{"queued": len(todo)})
}

// getFindingDupRisk returns the stored triage assessment (or {assessed:false}).
func (s *Server) getFindingDupRisk(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	dr, err := s.m.pg.GetFindingDupRisk(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if dr == nil {
		writeJSON(w, 200, map[string]any{"assessed": false})
		return
	}
	var parsed map[string]any
	_ = json.Unmarshal([]byte(dr.Rationale), &parsed)
	out := map[string]any{
		"assessed": true, "risk": dr.Risk, "score": dr.Score,
		"dup_risk": dr.Risk, "na_risk": dr.NaRisk, "verdict": dr.Verdict,
	}
	if parsed != nil {
		out["reasons"] = parsed["reasons"]
		out["novelty_tips"] = parsed["novelty_tips"]
	}
	writeJSON(w, 200, out)
}
