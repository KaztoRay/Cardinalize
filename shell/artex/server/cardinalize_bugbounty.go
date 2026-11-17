package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Cardinalize bug-bounty intake: paste a program's policy page URL (or its text)
// and the configured LLM derives the scope, out-of-scope list and testing rules.
// The derived IN-SCOPE assets become a hard task scope (the safety guard then
// physically blocks anything outside it), and the full policy — out-of-scope and
// every prohibition (no DoS, no social engineering, rate limits, test-accounts-only…)
// — is written into the task goal so the agent works WITHIN the rules.
//
// The LLM is the one configured in LLM settings (the active profile): the same model
// basis as everything else in Cardinalize.

// bbProgram is the structured policy the LLM extracts from a program page.
type bbProgram struct {
	Platform        string   `json:"platform"`
	Name            string   `json:"name"`
	Handle          string   `json:"handle"`
	InScope         []string `json:"in_scope"`
	OutOfScope      []string `json:"out_of_scope"`
	Prohibitions    []string `json:"prohibitions"`
	RateLimit       string   `json:"rate_limit"`
	TestAccountsOnly bool    `json:"test_accounts_only"`
	PolicySummary   string   `json:"policy_summary"`
	Notes           []string `json:"notes"`
}

var htmlTagRe = regexp.MustCompile(`(?s)<(script|style)[^>]*>.*?</\s*(script|style)\s*>`)
var anyTagRe = regexp.MustCompile(`(?s)<[^>]+>`)
var wsRe = regexp.MustCompile(`[ \t\r\f\v]+`)
var blankLinesRe = regexp.MustCompile(`\n{3,}`)

// htmlToText strips an HTML page down to readable text, bounded for the LLM.
func htmlToText(raw string, maxChars int) string {
	s := htmlTagRe.ReplaceAllString(raw, " ")
	s = anyTagRe.ReplaceAllString(s, "\n")
	// minimal entity decode for the common ones
	rep := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&nbsp;", " ")
	s = rep.Replace(s)
	s = wsRe.ReplaceAllString(s, " ")
	s = blankLinesRe.ReplaceAllString(s, "\n\n")
	s = strings.TrimSpace(s)
	if maxChars > 0 && len(s) > maxChars {
		s = s[:maxChars]
	}
	return s
}

// browserUA presents the fetcher as a real browser; some policy hosts serve a bare
// JS shell (or block) to an unknown bot UA. Generic — no user identity attached.
const browserUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

// setBrowserHeaders applies the browser-like request headers.
func setBrowserHeaders(req *http.Request, accept string) {
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9,ko;q=0.8")
}

// fetchProgramText downloads a program policy page and reduces it to text.
func fetchProgramText(ctx context.Context, rawURL string) (string, error) {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return "", fmt.Errorf("http(s) URL이 필요합니다")
	}
	// Bugcrowd engagement pages load their scope from a JSON API, not the HTML, so a
	// plain fetch yields no targets. Pull the structured brief+targets directly.
	if slug := bugcrowdEngagementSlug(rawURL); slug != "" {
		if txt, err := fetchBugcrowdEngagement(ctx, slug); err == nil && len(strings.TrimSpace(txt)) >= 200 {
			return txt, nil
		}
		// else fall through to the generic fetch below
	}
	// HackerOne program pages render scope client-side; its public GraphQL returns
	// the structured scopes + policy for a published program without auth.
	if handle := hackerOneHandle(rawURL); handle != "" {
		if txt, err := fetchHackerOneProgram(ctx, handle); err == nil && len(strings.TrimSpace(txt)) >= 200 {
			return txt, nil
		}
		// else fall through to the generic fetch below
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	setBrowserHeaders(req, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("프로그램 페이지 응답 코드 %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 3<<20))
	text := htmlToText(string(body), 24000)
	if len(strings.TrimSpace(text)) >= 200 {
		return text, nil
	}
	// Plain extraction came up short — the page is likely a client-rendered SPA/SSG
	// (Next.js, Nuxt, etc.). Salvage text embedded in the page's JSON state
	// (__NEXT_DATA__, JSON-LD, inline initial state) and meta descriptions before
	// giving up, so many modern policy pages still parse without a headless browser.
	if sal := salvageEmbeddedText(string(body), 24000); len(strings.TrimSpace(sal)) >= 200 {
		return sal, nil
	}
	return text, fmt.Errorf("페이지에서 본문을 거의 추출하지 못했습니다(자바스크립트 렌더링일 수 있음) — 정책 본문을 직접 붙여넣어 주세요")
}

var scriptBodyRe = regexp.MustCompile(`(?is)<script[^>]*>(.*?)</\s*script\s*>`)
var metaDescRe = regexp.MustCompile(`(?is)<meta[^>]+(?:name|property)=["'](?:description|og:description)["'][^>]+content=["']([^"']+)["']`)

// salvageEmbeddedText recovers readable text from a client-rendered page: meta
// descriptions plus every string value inside JSON embedded in <script> tags
// (Next.js/Nuxt state, JSON-LD, inline bootstrap data). Non-JSON scripts fail to
// parse and are skipped. Output is deduplicated and bounded for the LLM.
func salvageEmbeddedText(raw string, maxChars int) string {
	var sb strings.Builder
	seen := map[string]bool{}
	limit := maxChars
	if limit <= 0 {
		limit = 24000
	}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < 3 || seen[s] || sb.Len() > limit {
			return
		}
		seen[s] = true
		sb.WriteString(s)
		sb.WriteByte('\n')
	}
	var walk func(v any)
	walk = func(v any) {
		if sb.Len() > limit {
			return
		}
		switch t := v.(type) {
		case string:
			add(t)
		case []any:
			for _, x := range t {
				walk(x)
			}
		case map[string]any:
			for _, x := range t {
				walk(x)
			}
		}
	}
	for _, m := range metaDescRe.FindAllStringSubmatch(raw, -1) {
		add(html.UnescapeString(m[1]))
	}
	for _, m := range scriptBodyRe.FindAllStringSubmatch(raw, -1) {
		body := strings.TrimSpace(m[1])
		i := strings.IndexAny(body, "{[")
		if i < 0 {
			continue
		}
		var v any
		if json.Unmarshal([]byte(body[i:]), &v) != nil {
			continue
		}
		walk(v)
		if sb.Len() > limit {
			break
		}
	}
	s := strings.TrimSpace(sb.String())
	if maxChars > 0 && len(s) > maxChars {
		s = s[:maxChars]
	}
	return s
}

// bugcrowdEngagementSlug returns the engagement slug when rawURL is a Bugcrowd
// engagement page (bugcrowd.com[/h]/engagements/<slug>[/...]), else "".
func bugcrowdEngagementSlug(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host != "bugcrowd.com" && !strings.HasSuffix(host, ".bugcrowd.com") {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i, p := range parts {
		if p == "engagements" && i+1 < len(parts) && parts[i+1] != "" {
			return parts[i+1]
		}
	}
	return ""
}

// fetchBugcrowdEngagement pulls a Bugcrowd engagement's scope from its public
// changelog JSON API: the changelog index lists revisions, and the latest one's
// detail carries the brief plus the in/out-of-scope targets. The raw JSON (which
// keeps each target's in-scope flag) is handed to the LLM as the policy document.
func fetchBugcrowdEngagement(ctx context.Context, slug string) (string, error) {
	base := "https://bugcrowd.com/engagements/" + url.PathEscape(slug)
	idxBody, err := httpGetBody(ctx, base+"/changelog.json", "application/json")
	if err != nil {
		return "", err
	}
	var idx struct {
		Changelogs []struct {
			ID             string `json:"id"`
			Tags           string `json:"tags"`
			ChangelogState string `json:"changelogState"`
		} `json:"changelogs"`
	}
	if err := json.Unmarshal(idxBody, &idx); err != nil || len(idx.Changelogs) == 0 {
		return "", fmt.Errorf("bugcrowd changelog 없음")
	}
	id := ""
	for _, c := range idx.Changelogs { // prefer the state-marked Latest
		if c.ChangelogState == "Latest" {
			id = c.ID
			break
		}
	}
	if id == "" {
		for _, c := range idx.Changelogs { // else the newest revision touching targets
			if strings.Contains(c.Tags, "targets") {
				id = c.ID
				break
			}
		}
	}
	if id == "" {
		id = idx.Changelogs[0].ID
	}
	detail, err := httpGetBody(ctx, base+"/changelog/"+url.PathEscape(id)+".json", "application/json")
	if err != nil {
		return "", err
	}
	var d struct {
		Data struct {
			Brief struct {
				Name            string `json:"name"`
				Tagline         string `json:"tagline"`
				Description     string `json:"description"`
				TargetsOverview string `json:"targetsOverview"`
			} `json:"brief"`
			Scope []struct {
				Name    string `json:"name"`
				InScope bool   `json:"inScope"`
				Targets []struct {
					URI      string `json:"uri"`
					Name     string `json:"name"`
					Category string `json:"category"`
				} `json:"targets"`
			} `json:"scope"`
		} `json:"data"`
	}
	// Parse the structured brief into a scope-first document. The raw detail JSON can
	// be ~80KB (policy text alone exceeds the LLM budget), so a naive truncation drops
	// the targets entirely — put the scope list first, then as much policy as fits.
	if err := json.Unmarshal(detail, &d); err == nil {
		var in, out []string
		for _, g := range d.Data.Scope {
			for _, t := range g.Targets {
				id := strings.TrimSpace(t.URI)
				if id == "" {
					id = strings.TrimSpace(t.Name)
				}
				if id == "" {
					continue
				}
				line := "- " + id + " (" + t.Category + ")"
				if g.InScope {
					in = append(in, line)
				} else {
					out = append(out, line)
				}
			}
		}
		if len(in)+len(out) > 0 {
			var sb strings.Builder
			fmt.Fprintf(&sb, "Program: %s (platform bugcrowd, handle %s)\n\n", d.Data.Brief.Name, slug)
			sb.WriteString("In-scope assets:\n")
			sb.WriteString(strings.Join(in, "\n"))
			sb.WriteString("\n\nOut-of-scope assets:\n")
			sb.WriteString(strings.Join(out, "\n"))
			sb.WriteString("\n\nPolicy:\n")
			if remaining := 24000 - sb.Len(); remaining > 500 {
				policy := htmlToText(d.Data.Brief.Tagline+"\n"+d.Data.Brief.TargetsOverview+"\n"+d.Data.Brief.Description, remaining)
				sb.WriteString(policy)
			}
			return strings.TrimSpace(sb.String()), nil
		}
	}
	// Fallback: hand the raw (bounded) JSON to the LLM.
	s := strings.TrimSpace(string(detail))
	if len(s) > 24000 {
		s = s[:24000]
	}
	return s, nil
}

// httpGetBody does a browser-headed GET and returns the body on 200.
func httpGetBody(ctx context.Context, u, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	setBrowserHeaders(req, accept)
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("응답 코드 %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 3<<20))
}

var hackerOneHandleRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,60}$`)

// hackerOneReservedPaths are hackerone.com sections that are not program handles.
var hackerOneReservedPaths = map[string]bool{
	"directory": true, "opportunities": true, "hacktivity": true, "leaderboard": true,
	"users": true, "reports": true, "settings": true, "product": true, "sitemap": true,
	"bug-bounty-programs": true, "security": false, // "security" IS a real program (HackerOne's own)
}

// hackerOneHandle returns the program handle when rawURL is a hackerone.com program
// page (hackerone.com/<handle>[/...]), else "". A false hit falls back to a generic
// fetch, and a non-program handle is caught later when GraphQL returns a null team.
func hackerOneHandle(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host != "hackerone.com" && !strings.HasSuffix(host, ".hackerone.com") {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		return ""
	}
	h := parts[0]
	if reserved, ok := hackerOneReservedPaths[h]; ok && reserved {
		return ""
	}
	if !hackerOneHandleRe.MatchString(h) {
		return ""
	}
	return h
}

// collapseSpaces trims a scope instruction and flattens all runs of whitespace
// (newlines included) to single spaces so it fits on one scope row.
func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// fetchHackerOneProgram pulls a published HackerOne program's scope + policy from
// the public GraphQL API (no auth) and formats it as a policy document for the LLM:
// structured_scopes split into in-/out-of-scope by eligible_for_submission, then the
// full policy text. Returns an error (→ generic fallback) when the handle is not a
// public program.
func fetchHackerOneProgram(ctx context.Context, handle string) (string, error) {
	query := `query{team(handle:"` + handle + `"){handle name policy structured_scopes(first:100,archived:false){edges{node{asset_identifier asset_type eligible_for_submission instruction}}}}}`
	reqBody, _ := json.Marshal(map[string]string{"query": query})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://hackerone.com/graphql", strings.NewReader(string(reqBody)))
	if err != nil {
		return "", err
	}
	setBrowserHeaders(req, "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("hackerone graphql 응답 코드 %d", resp.StatusCode)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 3<<20))
	var r struct {
		Data struct {
			Team *struct {
				Handle           string `json:"handle"`
				Name             string `json:"name"`
				Policy           string `json:"policy"`
				StructuredScopes struct {
					Edges []struct {
						Node struct {
							AssetIdentifier string `json:"asset_identifier"`
							AssetType       string `json:"asset_type"`
							Eligible        bool   `json:"eligible_for_submission"`
							Instruction     string `json:"instruction"`
						} `json:"node"`
					} `json:"edges"`
				} `json:"structured_scopes"`
			} `json:"team"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "", err
	}
	t := r.Data.Team
	if t == nil {
		return "", fmt.Errorf("hackerone: %q 는 공개 프로그램이 아닙니다", handle)
	}
	var in, out []string
	for _, e := range t.StructuredScopes.Edges {
		n := e.Node
		line := "- " + n.AssetIdentifier + " (" + n.AssetType + ")"
		// Programs like IBM express scope as human-readable buckets
		// ("IBM Websites", asset_type OTHER) whose concrete domains/wildcards
		// (*.ibm.com, ibmcloud.com) live ONLY in the instruction text. Without
		// it the extractor sees an unmappable label and derives an empty scope,
		// so append the instruction (collapsed to one line, capped) to every
		// scope row.
		if instr := collapseSpaces(n.Instruction); instr != "" {
			if len(instr) > 500 {
				instr = instr[:500]
			}
			line += ": " + instr
		}
		if n.Eligible {
			in = append(in, line)
		} else {
			out = append(out, line)
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Program: %s (platform hackerone, handle %s)\n\n", t.Name, t.Handle)
	sb.WriteString("In-scope assets:\n")
	sb.WriteString(strings.Join(in, "\n"))
	sb.WriteString("\n\nOut-of-scope assets:\n")
	sb.WriteString(strings.Join(out, "\n"))
	sb.WriteString("\n\nPolicy:\n")
	sb.WriteString(t.Policy)
	s := strings.TrimSpace(sb.String())
	if len(s) > 24000 {
		s = s[:24000]
	}
	return s, nil
}

const bbAnalyzeSystem = `너는 버그바운티 프로그램 정책 분석가다. 주어진 프로그램 정책/스코프 문서에서 범위와 규정을 추출해 STRICT JSON 하나만 출력한다.
원칙:
- 문서에 IN-SCOPE로 명시된 자산만 in_scope에 넣는다. 추측하거나 새 자산을 만들지 않는다.
- 범위가 불확실하면 in_scope가 아니라 out_of_scope에 넣는다(보수적으로).
- in_scope/out_of_scope 항목은 문서에 적힌 그대로의 도메인/와일드카드/IP/CIDR/URL 문자열로 적는다.
- prohibitions에는 금지된 기법·행위를 간결한 항목으로 담는다(예: "DoS/부하 테스트 금지", "자동화 스캐너 금지", "사회공학 금지", "실제 사용자 데이터 접근 금지", "레이트리밋 준수").
설명 없이 JSON만 출력한다.`

const bbAnalyzeUserTmpl = `아래는 버그바운티 프로그램 정책 문서다. 다음 키를 가진 JSON 하나만 출력하라:
{
  "platform": "hackerone|bugcrowd|intigriti|self|... (아는 경우)",
  "name": "프로그램/대상 조직 이름",
  "handle": "프로그램 핸들(있으면)",
  "in_scope": ["문서에 적힌 그대로의 in-scope 자산들"],
  "out_of_scope": ["out-of-scope 자산/영역들"],
  "prohibitions": ["금지된 기법/행위 항목들"],
  "rate_limit": "명시된 요청 속도 제한(없으면 빈 문자열)",
  "test_accounts_only": true/false,
  "policy_summary": "정책 핵심 2~3문장 요약",
  "notes": ["주의/특이사항"]
}

문서:
"""
%s
"""`

// cleanScopeToken normalizes a bounty in-scope line into something classifyTarget
// can read: strips wildcards, schemes-in-text, trailing notes in parentheses, and
// surrounding punctuation. Returns "" when there's no host-like token.
func cleanScopeToken(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// drop trailing parenthetical notes: "example.com (web)" -> "example.com"
	if i := strings.IndexAny(s, "("); i > 0 {
		s = strings.TrimSpace(s[:i])
	}
	// take the first whitespace-separated token (handles "example.com - main site")
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	s = fields[0]
	s = strings.Trim(s, "`,;\"'")    // surrounding quotes/punctuation (keep * and . for now)
	s = strings.TrimPrefix(s, "*.")  // wildcard scope: "*.example.com" -> "example.com"
	s = strings.TrimPrefix(s, "*")   // a bare leftover "*"
	s = strings.TrimLeft(s, ".")     // drop any leading dot ("*.x"/".x" -> "x")
	return s
}

// cardinalizeBugBountyAnalyze fetches/parses a program policy, derives a hard scope
// and a rules-constrained task. Body: {url?, text?, start?, resolve_ips?}.
func (s *Server) cardinalizeBugBountyAnalyze(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL        string `json:"url"`
		Text       string `json:"text"`
		Start      bool   `json:"start"`
		ResolveIPs bool   `json:"resolve_ips"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	body.URL = strings.TrimSpace(body.URL)
	body.Text = strings.TrimSpace(body.Text)

	// Resolve the policy text: explicit text wins, else fetch the URL.
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	policyText := body.Text
	var fetchNote string
	if policyText == "" {
		if body.URL == "" {
			writeErr(w, 400, "프로그램 URL 또는 정책 본문이 필요합니다")
			return
		}
		txt, err := fetchProgramText(ctx, body.URL)
		if err != nil {
			writeErr(w, 422, err.Error())
			return
		}
		policyText = txt
		fetchNote = "URL에서 정책 본문을 가져와 분석했습니다"
	} else {
		fetchNote = "붙여넣은 정책 본문을 분석했습니다"
	}

	// Analyze with the active LLM profile (the LLM-settings model is the basis).
	profID := s.activeProfileID()
	if !s.validProfileID(profID) {
		writeErr(w, 400, "먼저 LLM 설정에서 모델을 연결하고 활성화해 주세요")
		return
	}
	complete := s.profileCompleter(profID)
	out, err := complete(ctx, bbAnalyzeSystem, fmt.Sprintf(bbAnalyzeUserTmpl, policyText))
	if err != nil {
		writeErr(w, 502, "LLM 분석 실패: "+err.Error())
		return
	}
	var prog bbProgram
	if err := json.Unmarshal([]byte(extractJSONObjectStr(out)), &prog); err != nil {
		writeErr(w, 502, "LLM 응답을 해석하지 못했습니다(JSON 아님). 정책 본문을 직접 붙여넣어 다시 시도해 주세요")
		return
	}

	// Map in-scope assets to enforceable task-scope entries (the hard gate).
	var scope []scopeEntry
	var unmapped []string
	seen := map[string]bool{}
	for _, raw := range prog.InScope {
		tok := cleanScopeToken(raw)
		if tok == "" {
			unmapped = append(unmapped, raw)
			continue
		}
		e, err := classifyTarget(tok)
		if err != nil {
			unmapped = append(unmapped, raw)
			continue
		}
		key := e.Kind + "|" + e.Value
		if seen[key] {
			continue
		}
		seen[key] = true
		scope = append(scope, e)
	}
	if len(scope) == 0 {
		writeJSON(w, 200, map[string]any{
			"ok":       false,
			"program":  prog,
			"fetch":    fetchNote,
			"error":    "in-scope 자산에서 가드가 강제할 수 있는 웹 범위(도메인/IP/CIDR)를 찾지 못했습니다. 정책을 확인하거나 범위를 직접 지정해 주세요",
			"unmapped": unmapped,
		})
		return
	}

	// Build a goal that carries the full rules so the agent stays compliant.
	goal := buildBountyGoal(prog)
	name := "bounty:" + firstNonEmptyStr(prog.Name, prog.Handle, scope[0].Value)
	description := "Cardinalize 버그바운티 작업 — " + firstNonEmptyStr(prog.Name, body.URL, scope[0].Value)

	t, err := s.m.CreateTaskWithOptions(description, goal, db.TaskCreateOptions{Name: name})
	if err != nil {
		writeErr(w, 500, "작업 생성 실패: "+err.Error())
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)

	var added []scopeEntry
	var warnings []string
	for _, e := range scope {
		if _, err := s.m.Assets().AddAgentScope(taskID, e.Kind, e.Value, "버그바운티 프로그램 스코프에서 도출", "auto"); err != nil {
			warnings = append(warnings, fmt.Sprintf("%s %s: %v", e.Kind, e.Value, err))
			continue
		}
		added = append(added, e)
	}
	if len(unmapped) > 0 {
		warnings = append(warnings, fmt.Sprintf("가드로 강제할 수 없어 범위에서 제외한 in-scope 항목 %d개(모바일 앱/소스 등일 수 있음): %s",
			len(unmapped), strings.Join(unmapped, ", ")))
	}

	started := false
	if body.Start && len(added) > 0 {
		s.launchTask(t, description+" "+goal, false)
		started = true
	}
	log.Printf("[bounty] #%s %s, 범위 %d개, 시작=%v", t.ID, firstNonEmptyStr(prog.Name, body.URL), len(added), started)

	writeJSON(w, 201, map[string]any{
		"ok":       true,
		"program":  prog,
		"fetch":    fetchNote,
		"task":     taskDTO(t, s.resolvedTaskStatus(t)),
		"scope":    added,
		"warnings": warnings,
		"started":  started,
	})
}

// buildBountyGoal renders the program rules into a task goal the agent must honor.
func buildBountyGoal(p bbProgram) string {
	var b strings.Builder
	name := firstNonEmptyStr(p.Name, p.Handle, "대상 프로그램")
	fmt.Fprintf(&b, "버그바운티 프로그램 '%s'에 대한 인가된 보안 평가. 반드시 아래 프로그램 규정 안에서만 수행한다.\n\n", name)
	if strings.TrimSpace(p.PolicySummary) != "" {
		fmt.Fprintf(&b, "[정책 요약]\n%s\n\n", strings.TrimSpace(p.PolicySummary))
	}
	if len(p.InScope) > 0 {
		fmt.Fprintf(&b, "[In-Scope]\n- %s\n\n", strings.Join(p.InScope, "\n- "))
	}
	if len(p.OutOfScope) > 0 {
		fmt.Fprintf(&b, "[Out-of-Scope — 절대 건드리지 말 것]\n- %s\n\n", strings.Join(p.OutOfScope, "\n- "))
	}
	prohib := append([]string{}, p.Prohibitions...)
	if strings.TrimSpace(p.RateLimit) != "" {
		prohib = append(prohib, "요청 속도 제한 준수: "+strings.TrimSpace(p.RateLimit))
	}
	if p.TestAccountsOnly {
		prohib = append(prohib, "테스트 계정만 사용(실제 사용자 데이터/계정 접근 금지)")
	}
	if len(prohib) > 0 {
		fmt.Fprintf(&b, "[금지 규정 — 위반 시 즉시 중단]\n- %s\n\n", strings.Join(prohib, "\n- "))
	}
	b.WriteString("목표: 범위 내에서 취약점을 발견하고 비파괴적 증거로 입증한다. 규정에 어긋나는 행위(파괴적 테스트, DoS, 사회공학, 범위 밖 접근)는 수행하지 않는다.")
	return b.String()
}

// extractJSONObjectStr returns the first {...} JSON object substring in s, or s.
func extractJSONObjectStr(s string) string {
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}
