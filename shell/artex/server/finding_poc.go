package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Finding PoC generation: the active LLM writes a submission-ready proof-of-concept
// document from a finding's evidence, stored per-finding (finding_pocs) and bundled
// into the evidence ZIP. Separate from the detailed report — this is the reproduction
// artifact a bug-bounty submission attaches.

const pocSystemPrompt = authorizedPreambleKO + `너는 버그바운티 PoC(개념증명) 작성자다. 주어진 취약점 정보로 제출용 PoC 문서를 Markdown 하나로만 작성한다.
포함할 절(있는 정보로만, 억측 금지):
- 제목
- 요약(1~2문장)
- 영향
- 사전 조건(필요 시)
- 재현 절차(번호 단계, 실제 요청/명령 포함 — 가능하면 curl 또는 셀 명령으로 복붙 가능하게)
- 예상 결과(취약함을 보이는 응답/증거)
- 보완 권고
원칙: 제공된 증거/대상에 근거해서만 작성하고, 없는 엔드포인트·파라미터·값을 지어내지 않는다. 문서 외 설명이나 사족은 출력하지 않는다.`

func clip(s string, max int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > max {
		return string(r[:max]) + "\n…(생략)"
	}
	return s
}

// cardinalizeGeneratePoc runs the active LLM to write a PoC for a finding and stores it.
func (s *Server) cardinalizeGeneratePoc(w http.ResponseWriter, r *http.Request) {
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
	title := f.Name
	if strings.TrimSpace(title) == "" {
		title = f.VulnClass
	}
	fmt.Fprintf(&b, "취약점: %s\n분류(vulnclass): %s\n심각도: %s\n", title, f.VulnClass, f.Severity)
	if strings.TrimSpace(f.Summary) != "" {
		fmt.Fprintf(&b, "\n요약:\n%s\n", clip(f.Summary, 3000))
	}
	if strings.TrimSpace(f.Evidence) != "" {
		fmt.Fprintf(&b, "\n증거(요청/응답·관찰):\n%s\n", clip(f.Evidence, 7000))
	}
	if strings.TrimSpace(f.Report) != "" {
		fmt.Fprintf(&b, "\n상세 보고서:\n%s\n", clip(f.Report, 7000))
	}

	complete := s.profileCompleter(profID)
	poc, err := complete(r.Context(), pocSystemPrompt, b.String())
	if err != nil {
		writeErr(w, 502, "PoC 생성 실패: "+err.Error())
		return
	}
	poc = strings.TrimSpace(poc)
	if poc == "" {
		writeErr(w, 502, "LLM이 PoC 내용을 반환하지 않았습니다. 다시 시도해 주세요")
		return
	}
	if err := s.m.pg.SetFindingPoc(r.Context(), id, poc); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"poc": poc})
}

const reportSystemPrompt = authorizedPreambleKO + `너는 취약점 보고서 작성자다. 주어진 취약점 정보로 상세 보고서를 Markdown 하나로만 작성한다.
포함할 절(있는 정보로만, 억측 금지): 제목, 개요(무엇이 어떻게 취약한가), 영향, 재현·검증 절차, 핵심 증거(요청/응답 등 관찰된 사실), 보완 권고.
원칙: 제공된 증거·대상에 근거해서만 작성하고, 없는 엔드포인트·파라미터·값을 지어내지 않는다. 문서 외 설명이나 사족은 출력하지 않는다.`

// cardinalizeRegenerateReport rewrites a finding's detailed report with the active LLM.
func (s *Server) cardinalizeRegenerateReport(w http.ResponseWriter, r *http.Request) {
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
	title := f.Name
	if strings.TrimSpace(title) == "" {
		title = f.VulnClass
	}
	fmt.Fprintf(&b, "취약점: %s\n분류(vulnclass): %s\n심각도: %s\n", title, f.VulnClass, f.Severity)
	if strings.TrimSpace(f.Summary) != "" {
		fmt.Fprintf(&b, "\n요약:\n%s\n", clip(f.Summary, 3000))
	}
	if strings.TrimSpace(f.Evidence) != "" {
		fmt.Fprintf(&b, "\n증거(요청/응답·관찰):\n%s\n", clip(f.Evidence, 9000))
	}
	if strings.TrimSpace(f.Report) != "" {
		fmt.Fprintf(&b, "\n기존 보고서(참고용, 더 정확·명확하게 다시 작성):\n%s\n", clip(f.Report, 6000))
	}

	complete := s.profileCompleter(profID)
	report, err := complete(r.Context(), reportSystemPrompt, b.String())
	if err != nil {
		writeErr(w, 502, "보고서 재작성 실패: "+err.Error())
		return
	}
	report = strings.TrimSpace(report)
	if report == "" {
		writeErr(w, 502, "LLM이 보고서 내용을 반환하지 않았습니다. 다시 시도해 주세요")
		return
	}
	if _, err := s.m.pg.SetFindingReportByID(id, report); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"report": report})
}

// getFindingPoc returns the stored PoC for a finding (empty string when none).
func (s *Server) getFindingPoc(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	poc, err := s.m.pg.GetFindingPoc(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"poc": poc})
}
