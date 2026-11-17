package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Bug-bounty submission: compose a platform-formatted submission report + PoC from a
// finding with a chosen LLM profile (GPT or Claude), then submit it directly to the
// platform's API. HackerOne exposes a hacker submission API
// (POST /v1/hackers/reports); Bugcrowd does NOT provide a researcher create-submission
// API, so that platform falls back to manual submission (we return the composed
// content to copy). Credentials are stored server-side and never returned.

const settingBBSubmitCreds = "cardinalize_bb_submit_creds"

// bbSubmitCreds holds the per-platform API credentials used to submit. Only
// HackerOne has a researcher submission API today.
type bbSubmitCreds struct {
	HackerOneUsername string `json:"hackerone_username"`
	HackerOneToken    string `json:"hackerone_token"`
}

func (s *Server) getBBSubmitCreds() bbSubmitCreds {
	var c bbSubmitCreds
	if raw, ok, err := s.m.pg.GetSetting(settingBBSubmitCreds); err == nil && ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	return c
}

// cardinalizeSubmitCredsStatus reports which platforms are configured WITHOUT ever
// returning the stored secrets.
func (s *Server) cardinalizeSubmitCredsStatus(w http.ResponseWriter, r *http.Request) {
	c := s.getBBSubmitCreds()
	writeJSON(w, 200, map[string]any{
		"hackerone_configured": strings.TrimSpace(c.HackerOneUsername) != "" && strings.TrimSpace(c.HackerOneToken) != "",
		"hackerone_username":   c.HackerOneUsername, // identifier only, never the token
	})
}

// cardinalizeSubmitCredsSet stores the HackerOne API username + token. An empty
// token keeps the existing one (so the operator can update the username alone); to
// clear, both are sent empty.
func (s *Server) cardinalizeSubmitCredsSet(w http.ResponseWriter, r *http.Request) {
	var in bbSubmitCreds
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	cur := s.getBBSubmitCreds()
	cur.HackerOneUsername = strings.TrimSpace(in.HackerOneUsername)
	if strings.TrimSpace(in.HackerOneToken) != "" {
		cur.HackerOneToken = strings.TrimSpace(in.HackerOneToken)
	}
	if cur.HackerOneUsername == "" {
		cur.HackerOneToken = "" // clearing the identifier clears the token too
	}
	b, _ := json.Marshal(cur)
	if err := s.m.pg.SetSetting(settingBBSubmitCreds, string(b)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "hackerone_configured": cur.HackerOneUsername != "" && cur.HackerOneToken != ""})
}

// validSeverityRating maps a finding severity to a HackerOne severity_rating; unknown
// values default to medium so a submission always carries a valid rating.
func validSeverityRating(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "low":
		return "low"
	case "none", "informational", "info":
		return "none"
	default:
		return "medium"
	}
}

const submissionComposeSystem = `너는 버그바운티 제출 전문가다. 주어진 취약점 정보로 플랫폼에 제출할 신고서를 작성한다.
STRICT JSON 하나만 출력한다(코드펜스·설명 금지):
{
  "title": "간결하고 구체적인 제목",
  "severity_rating": "none|low|medium|high|critical",
  "impact": "공격자가 얻을 수 있는 보안 영향(한 단락)",
  "vulnerability_information": "마크다운 본문: 요약, 영향받는 자산/엔드포인트, 재현 절차(번호 단계, 실제 요청/명령), 예상 결과·증거, 보완 권고"
}
원칙: 제공된 증거/대상에 근거해서만 작성하고 없는 엔드포인트·파라미터·값을 지어내지 않는다. 한국어로 작성하되 기술 용어·페이로드·명령은 원문 유지. JSON 외 텍스트를 절대 출력하지 않는다.`

// KISA 신고포상제(한국인터넷진흥원)는 "최신 버전 소프트웨어의 신규 취약점"만 대상이며 운영 중
// 서비스/웹사이트는 제외된다. 소프트웨어·오픈소스 취약점을 KISA 양식으로 작성한다.
const submissionComposeSystemKISA = `너는 KISA 신고포상제(한국인터넷진흥원) 취약점 신고서 작성 전문가다. 최신 버전 소프트웨어의 신규 취약점을 KISA 양식으로 작성한다.
STRICT JSON 하나만 출력한다(코드펜스·설명 금지):
{
  "title": "간결한 제목(대상 소프트웨어·버전 포함)",
  "severity_rating": "none|low|medium|high|critical",
  "impact": "취약점으로 인한 보안 영향(한 단락)",
  "vulnerability_information": "마크다운 본문: 대상 소프트웨어/버전, 취약점 유형(CWE), 상세 설명, 재현 절차(PoC — 실제 명령/코드), 영향, 완화 방안"
}
원칙:
- 운영 중 서비스가 아니라 소프트웨어(또는 오픈소스) 자체의 결함으로 기술한다.
- 개인정보(이름·이메일·주민번호 등)를 절대 포함하지 않는다.
- 제공된 증거/코드에 근거해서만 작성하고 없는 값을 지어내지 않는다.
- 한국어로 작성하되 기술 용어·페이로드·코드는 원문 유지. JSON 외 텍스트를 절대 출력하지 않는다.`

// submissionComposeSystemFor returns the compose system prompt tuned for the target
// platform. KISA gets the software-vulnerability format; everything else uses the
// general bug-bounty format.
func submissionComposeSystemFor(platform string) string {
	if strings.ToLower(strings.TrimSpace(platform)) == "kisa" {
		return submissionComposeSystemKISA
	}
	return submissionComposeSystem
}

// composedSubmission is the structured submission the LLM returns.
type composedSubmission struct {
	Title          string `json:"title"`
	SeverityRating string `json:"severity_rating"`
	Impact         string `json:"impact"`
	VulnInfo       string `json:"vulnerability_information"`
}

// cardinalizeComposeSubmission regenerates the PoC and composes a platform-formatted
// submission (title/severity/impact/body) for a finding with the selected LLM
// profile. The PoC is stored (finding_pocs) and appended to the submission body so
// the submitted report carries the reproduction artifact inline.
func (s *Server) cardinalizeComposeSubmission(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	var body struct {
		ProfileID int64  `json:"profile_id"`
		Platform  string `json:"platform"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body)

	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	profID := body.ProfileID
	if !s.validProfileID(profID) {
		profID = s.activeProfileID()
	}
	if !s.validProfileID(profID) {
		writeErr(w, 400, "먼저 LLM 설정에서 모델을 연결하고 활성화하거나, 제출에 사용할 프로필을 선택해 주세요")
		return
	}
	complete := s.profileCompleter(profID)

	// Context block shared by the PoC and the submission composer.
	title := strings.TrimSpace(f.Name)
	if title == "" {
		title = f.VulnClass
	}
	var ctxB strings.Builder
	fmt.Fprintf(&ctxB, "취약점: %s\n분류(vulnclass): %s\n심각도: %s\n", title, f.VulnClass, f.Severity)
	if strings.TrimSpace(f.Summary) != "" {
		fmt.Fprintf(&ctxB, "\n요약:\n%s\n", clip(f.Summary, 3000))
	}
	if strings.TrimSpace(f.Evidence) != "" {
		fmt.Fprintf(&ctxB, "\n증거(요청/응답·관찰):\n%s\n", clip(f.Evidence, 8000))
	}
	if strings.TrimSpace(f.Report) != "" {
		fmt.Fprintf(&ctxB, "\n상세 보고서:\n%s\n", clip(f.Report, 6000))
	}
	context := ctxB.String()

	// 1) Regenerate the PoC with the chosen profile and store it.
	poc, perr := complete(r.Context(), pocSystemPrompt, context)
	poc = strings.TrimSpace(poc)
	if perr == nil && poc != "" {
		_ = s.m.pg.SetFindingPoc(r.Context(), id, poc)
	}

	// 2) Compose the structured submission.
	composeInput := context
	if poc != "" {
		composeInput += "\n\n생성된 PoC(참고, 재현 절차에 반영):\n" + clip(poc, 6000)
	}
	raw, cerr := complete(r.Context(), submissionComposeSystemFor(body.Platform), composeInput)
	if cerr != nil {
		writeErr(w, 502, "제출 레포트 생성 실패: "+cerr.Error())
		return
	}
	var cs composedSubmission
	if err := json.Unmarshal([]byte(extractJSONObjectStr(raw)), &cs); err != nil {
		writeErr(w, 502, "LLM이 제출 양식 JSON을 반환하지 않았습니다. 다시 시도해 주세요")
		return
	}
	cs.Title = strings.TrimSpace(cs.Title)
	if cs.Title == "" {
		cs.Title = title
	}
	cs.SeverityRating = validSeverityRating(cs.SeverityRating)
	cs.VulnInfo = strings.TrimSpace(cs.VulnInfo)
	// Append the PoC to the submission body so the reproduction artifact ships inline.
	if poc != "" {
		cs.VulnInfo += "\n\n---\n\n## PoC\n\n" + poc
	}
	// Persist the composed submission body as the finding's report so it is reviewable later.
	if cs.VulnInfo != "" {
		_, _ = s.m.pg.SetFindingReportByID(id, cs.VulnInfo)
	}

	writeJSON(w, 200, map[string]any{
		"title":                     cs.Title,
		"severity_rating":           cs.SeverityRating,
		"impact":                    strings.TrimSpace(cs.Impact),
		"vulnerability_information": cs.VulnInfo,
		"poc":                       poc,
	})
}

// cardinalizeSubmitFinding submits a composed report to the platform. HackerOne is
// submitted via its hacker API; Bugcrowd has no researcher submission API, so it
// returns a clear manual-submission response. This is an external, hard-to-reverse
// action — the GUI confirms it per finding before calling this.
func (s *Server) cardinalizeSubmitFinding(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	var in struct {
		Platform string `json:"platform"`
		Handle   string `json:"handle"`
		Title    string `json:"title"`
		Severity string `json:"severity_rating"`
		Impact   string `json:"impact"`
		VulnInfo string `json:"vulnerability_information"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	in.Platform = strings.ToLower(strings.TrimSpace(in.Platform))
	in.Handle = strings.TrimSpace(in.Handle)
	in.Title = strings.TrimSpace(in.Title)
	in.VulnInfo = strings.TrimSpace(in.VulnInfo)
	if in.Title == "" || in.VulnInfo == "" {
		writeErr(w, 400, "제목과 신고 본문을 먼저 생성/입력해 주세요")
		return
	}

	switch in.Platform {
	case "hackerone":
		if in.Handle == "" {
			writeErr(w, 400, "HackerOne 프로그램 핸들(team_handle)을 입력해 주세요")
			return
		}
		creds := s.getBBSubmitCreds()
		if strings.TrimSpace(creds.HackerOneUsername) == "" || strings.TrimSpace(creds.HackerOneToken) == "" {
			writeErr(w, 409, "HackerOne API 자격증명이 설정되지 않았습니다. 제출 연동 설정에서 API username·token을 저장해 주세요")
			return
		}
		reportID, reportURL, serr := submitToHackerOne(r.Context(), creds, in.Handle, in.Title, in.VulnInfo, in.Impact, validSeverityRating(in.Severity))
		status := "submitted"
		detail := ""
		if serr != nil {
			status = "failed"
			detail = serr.Error()
		}
		_, _ = s.m.pg.AddFindingSubmission(r.Context(), db.FindingSubmission{
			FindingID: id, Platform: "hackerone", Handle: in.Handle,
			ReportID: reportID, ReportURL: reportURL, Status: status, Detail: detail,
		})
		if serr != nil {
			writeErr(w, 502, "HackerOne 제출 실패: "+serr.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "report_id": reportID, "report_url": reportURL})
	case "bugcrowd", "intigriti", "kisa":
		// These platforms have no public researcher create-submission API, so the
		// server cannot post on the operator's behalf. Return the submission page URL
		// and platform-specific guidance; the operator submits the composed content
		// manually (the GUI offers copy + open-page).
		writeJSON(w, 200, map[string]any{
			"ok":         false,
			"manual":     true,
			"message":    manualSubmitGuidance(in.Platform),
			"submit_url": manualSubmitURL(in.Platform, in.Handle),
		})
	default:
		writeErr(w, 400, "지원하지 않는 플랫폼입니다(hackerone, bugcrowd, intigriti, kisa)")
	}
}

// manualSubmitURL returns the platform's human submission page for a manual submit.
func manualSubmitURL(platform, handle string) string {
	handle = strings.Trim(strings.TrimSpace(handle), "/")
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "bugcrowd":
		if handle != "" {
			return "https://bugcrowd.com/" + handle
		}
		return "https://bugcrowd.com/programs"
	case "intigriti":
		if handle != "" {
			return "https://app.intigriti.com/researcher/submit/" + handle
		}
		return "https://app.intigriti.com/researcher/dashboard"
	case "kisa":
		// 사이버 보안 취약점 정보포털(KNVD) — 로그인 후 취약점 신고접수.
		return "https://knvd.krcert.or.kr/"
	}
	return ""
}

// manualSubmitGuidance returns platform-specific instructions for a manual submit.
func manualSubmitGuidance(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "bugcrowd":
		return "Bugcrowd는 연구자 제출 API를 제공하지 않습니다. 생성된 제목·본문·PoC를 복사해 제출 페이지에서 직접 제출하세요."
	case "intigriti":
		return "Intigriti는 공개 연구자 제출 API가 없습니다. 생성된 내용을 복사해 제출 페이지에서 직접 제출하세요."
	case "kisa":
		return "KISA 신고포상제는 API가 없습니다. knvd.krcert.or.kr 로그인 후 '취약점 신고접수'에서 제출하세요. 주의: 최신 버전 소프트웨어의 신규 취약점만 대상(운영 서비스 제외), 개인정보 미포함, 제조사 패치 후 90일 외부 비공개."
	}
	return "생성된 내용을 복사해 플랫폼 제출 페이지에서 직접 제출하세요."
}

// submitToHackerOne posts a report to HackerOne's hacker submission API
// (POST /v1/hackers/reports, HTTP Basic auth). Returns the created report id and a
// public URL, or an error carrying the platform's message.
func submitToHackerOne(ctx context.Context, creds bbSubmitCreds, handle, title, vulnInfo, impact, severity string) (reportID, reportURL string, err error) {
	if strings.TrimSpace(impact) == "" {
		impact = "제출 본문 참조." // impact is required by the API
	}
	payload := map[string]any{
		"data": map[string]any{
			"type": "report",
			"attributes": map[string]any{
				"team_handle":               handle,
				"title":                     title,
				"vulnerability_information": vulnInfo,
				"impact":                    impact,
				"severity_rating":           severity,
			},
		},
	}
	buf, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.hackerone.com/v1/hackers/reports", bytes.NewReader(buf))
	if err != nil {
		return "", "", err
	}
	req.SetBasicAuth(creds.HackerOneUsername, creds.HackerOneToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("status %d: %s", resp.StatusCode, hackerOneErrText(raw))
	}
	var out struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				URL string `json:"url"`
			} `json:"attributes"`
		} `json:"data"`
	}
	_ = json.Unmarshal(raw, &out)
	reportID = out.Data.ID
	reportURL = out.Data.Attributes.URL
	if reportURL == "" && reportID != "" {
		reportURL = "https://hackerone.com/reports/" + reportID
	}
	return reportID, reportURL, nil
}

// hackerOneErrText pulls human-readable messages out of a JSON:API error body.
func hackerOneErrText(raw []byte) string {
	var e struct {
		Errors []struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if json.Unmarshal(raw, &e) == nil && len(e.Errors) > 0 {
		var parts []string
		for _, er := range e.Errors {
			msg := strings.TrimSpace(er.Detail)
			if msg == "" {
				msg = strings.TrimSpace(er.Title)
			}
			if msg != "" {
				parts = append(parts, msg)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "; ")
		}
	}
	return clip(string(raw), 400)
}

// cardinalizeSubmissionHandoff builds an agent-handoff brief for platforms with no
// researcher submission API (Bugcrowd/Intigriti/KISA): a ready-to-run prompt that an
// external browser agent (Claude Code/Codex CLI) or the in-app browser can execute to
// open the submit page and fill each form field with the composed values — while the
// operator keeps login, CAPTCHA, and the final submit click. The server never drives
// the external form itself.
func (s *Server) cardinalizeSubmissionHandoff(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	var in struct {
		Platform string `json:"platform"`
		Handle   string `json:"handle"`
		Title    string `json:"title"`
		Severity string `json:"severity_rating"`
		Impact   string `json:"impact"`
		VulnInfo string `json:"vulnerability_information"`
		Poc      string `json:"poc"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	in.Platform = strings.ToLower(strings.TrimSpace(in.Platform))
	if strings.TrimSpace(in.Title) == "" || strings.TrimSpace(in.VulnInfo) == "" {
		writeErr(w, 400, "제목과 신고 본문을 먼저 생성/입력해 주세요")
		return
	}
	url := manualSubmitURL(in.Platform, in.Handle)
	prompt := buildAgentHandoffPrompt(in.Platform, url, in.Title, validSeverityRating(in.Severity), in.Impact, in.VulnInfo, in.Poc)
	writeJSON(w, 200, map[string]any{"submit_url": url, "agent_prompt": prompt})
}

// platformFormFields returns a human description of the target platform's submission
// form fields so the agent maps the composed values to the right inputs.
func platformFormFields(platform string) string {
	switch platform {
	case "bugcrowd":
		return "Bugcrowd 제출 폼 필드: Title, Description(Markdown), Bug URL/Asset, VRT(취약점 분류), Severity(P1~P5)."
	case "intigriti":
		return "Intigriti 제출 폼 필드: Title, Domain/Asset, Endpoint(선택), Type(취약점 유형), Severity(CVSS), Description, PoC."
	case "kisa":
		return "KNVD 취약점 신고접수 폼 필드: 제목(필요 시 [어플리케이션] 포함), 대상 소프트웨어/버전, 취약점 유형, 상세 설명, 재현 절차(PoC), 영향, 완화 방안. 개인정보는 절대 포함하지 않는다."
	default:
		return "제출 폼의 제목·심각도·설명·PoC 필드에 맞춰 입력한다."
	}
}

// buildAgentHandoffPrompt renders the copy-paste prompt the operator feeds to an
// external browser agent.
func buildAgentHandoffPrompt(platform, url, title, severity, impact, vulnInfo, poc string) string {
	name := platform
	switch platform {
	case "bugcrowd":
		name = "Bugcrowd"
	case "intigriti":
		name = "Intigriti"
	case "kisa":
		name = "KISA 신고포상제(KNVD)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "다음 취약점을 %s 제출 폼에 대신 입력해줘. 브라우저 도구로 아래 제출 URL을 열고, 내가 로그인한 상태에서 각 필드를 제공된 값 그대로 채운 뒤 **제출(Submit) 버튼은 누르지 말고 멈춰서** 내 검토를 기다려. 값을 지어내지 말고, CAPTCHA가 나오면 나에게 넘겨. 로그인·CAPTCHA·최종 제출 클릭은 내가 직접 한다. 폼 필드 이름이 다르면 가장 근접한 필드에 매핑하고, 확실치 않으면 멈춰서 물어봐.\n\n", name)
	if url != "" {
		fmt.Fprintf(&b, "제출 URL: %s\n\n", url)
	}
	fmt.Fprintf(&b, "%s\n\n", platformFormFields(platform))
	fmt.Fprintf(&b, "[제목]\n%s\n\n[심각도]\n%s\n\n", strings.TrimSpace(title), severity)
	if strings.TrimSpace(impact) != "" {
		fmt.Fprintf(&b, "[영향]\n%s\n\n", strings.TrimSpace(impact))
	}
	fmt.Fprintf(&b, "[신고 본문 / 설명 (마크다운)]\n%s\n", strings.TrimSpace(vulnInfo))
	if strings.TrimSpace(poc) != "" {
		fmt.Fprintf(&b, "\n[PoC 첨부]\n%s\n", strings.TrimSpace(poc))
	}
	return b.String()
}

// listFindingSubmissions returns a finding's submission history.
func (s *Server) listFindingSubmissions(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	items, err := s.m.pg.ListFindingSubmissions(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"submissions": items})
}
