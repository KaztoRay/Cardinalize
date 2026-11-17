package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Finding duplicate-risk assessment: the LLM rates how likely a finding is already
// reported on a bug-bounty platform (a "duplicate", which earns no bounty), so the
// operator submits novel findings and skips the ones that will be rejected.

const dupRiskSystemPrompt = `너는 버그바운티 중복(duplicate) 위험 평가자다. 주어진 취약점이 해당 프로그램에 "이미 다른 연구자가 신고했을" 가능성(중복 위험)을 평가한다.
고려 요소:
- 취약점 유형의 흔함: XSS, open redirect, 보안 헤더 누락, clickjacking, CSRF, 정보 노출 등은 매우 흔해 중복 위험↑.
- 표면성·난이도: 자동 스캐너나 기초 점검으로 쉽게 찾는 저난도·표면적 발견일수록 중복↑.
- 대상 인기도: 유명·대형 프로그램일수록 연구자가 많아 중복↑.
- 신규성 요소: 고유한 공격 체인, 비자명한 전제조건, 독특한 엔드포인트·파라미터, 비즈니스 로직 결함, 인증/권한 우회 등은 중복↓.
STRICT JSON 하나만 출력한다(코드펜스·설명 금지):
{"risk":"high|medium|low","score":<0-100 정수, 높을수록 중복 가능성↑>,"reasons":["간결한 근거"],"novelty_tips":["중복을 피하거나 신규성을 높이는 실행 팁"]}
원칙: 제공된 정보에 근거해서만 평가하고 억측하지 않는다. JSON 외 텍스트를 절대 출력하지 않는다.`

// dupRiskAssessment is the structured result the LLM returns.
type dupRiskAssessment struct {
	Risk        string   `json:"risk"`
	Score       int      `json:"score"`
	Reasons     []string `json:"reasons"`
	NoveltyTips []string `json:"novelty_tips"`
}

func normDupRisk(r string) string {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "high":
		return "high"
	case "low":
		return "low"
	default:
		return "medium"
	}
}

// cardinalizeAssessDupRisk assesses one finding's duplicate risk with the active LLM.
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

	complete := s.profileCompleter(profID)
	raw, cerr := complete(r.Context(), dupRiskSystemPrompt, b.String())
	if cerr != nil {
		writeErr(w, 502, "중복 위험 평가 실패: "+cerr.Error())
		return
	}
	var a dupRiskAssessment
	if err := json.Unmarshal([]byte(extractJSONObjectStr(raw)), &a); err != nil {
		if strings.TrimSpace(raw) == "" {
			writeErr(w, 502, "선택한 모델이 평가를 거부했거나 빈 응답을 반환했습니다. 다시 시도해 주세요")
			return
		}
		writeErr(w, 502, "LLM이 평가 JSON을 반환하지 않았습니다. 다시 시도해 주세요")
		return
	}
	a.Risk = normDupRisk(a.Risk)
	if a.Score < 0 {
		a.Score = 0
	}
	if a.Score > 100 {
		a.Score = 100
	}
	rationale, _ := json.Marshal(map[string]any{"reasons": a.Reasons, "novelty_tips": a.NoveltyTips})
	if err := s.m.pg.SetFindingDupRisk(r.Context(), id, a.Risk, a.Score, string(rationale)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"risk":         a.Risk,
		"score":        a.Score,
		"reasons":      a.Reasons,
		"novelty_tips": a.NoveltyTips,
	})
}

// getFindingDupRisk returns the stored duplicate-risk assessment (or null).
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
	out := map[string]any{"assessed": true, "risk": dr.Risk, "score": dr.Score}
	if parsed != nil {
		out["reasons"] = parsed["reasons"]
		out["novelty_tips"] = parsed["novelty_tips"]
	}
	writeJSON(w, 200, out)
}
