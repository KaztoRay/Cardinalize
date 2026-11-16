package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/probe"
	"github.com/Autumn-27/artex/cardinalize/safety"
	"github.com/Autumn-27/artex/cardinalize/verification"
	"github.com/Autumn-27/artex/db"
)

// Cardinalize finding verification bridge.
//
// Connects the deterministic validators (cardinalize/probe) to ARTEX's real findings:
// an operator verifies a finding, and Cardinalize actually reproduces the exploit
// against the finding's target and returns a CONFIRMED / REFUTED / PLAUSIBLE verdict
// backed by evidence — the anti-hallucination output boundary, now on live findings.
//
// Active exploitation is gated: the target URL must fall inside the finding's TASK
// scope (fail-closed), and the operator triggers it explicitly.

type verifyVerdict struct {
	FindingID     string           `json:"finding_id"`
	Kind          string           `json:"kind"`
	Target        string           `json:"target"`
	Param         string           `json:"param"`
	Status        string           `json:"status"` // confirmed | plausible | refuted | unverified
	Confidence    float64          `json:"confidence"`
	Reproductions int              `json:"reproductions"`
	Detail        string           `json:"detail"`
	Evidence      []map[string]any `json:"evidence"`
	VerifiedAt    time.Time        `json:"verified_at"`
}

type verifyCache struct {
	mu sync.Mutex
	m  map[string]verifyVerdict
}

var findingVerdicts = verifyCache{m: map[string]verifyVerdict{}}

func (c *verifyCache) get(id string) (verifyVerdict, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[id]
	return v, ok
}

func (c *verifyCache) put(id string, v verifyVerdict) {
	c.mu.Lock()
	c.m[id] = v
	c.mu.Unlock()
}

// cardinalizeVerifyStatus returns the cached verdict for a finding, if any.
func (s *Server) cardinalizeVerifyStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if v, ok := findingVerdicts.get(id); ok {
		writeJSON(w, 200, map[string]any{"verdict": v})
		return
	}
	writeJSON(w, 200, map[string]any{"verdict": nil})
}

// cardinalizeVerifyFinding reproduces a finding's exploit with the matching validator
// and returns a graded verdict. Body: {url, param, kind?}. The URL must be inside the
// finding's task scope.
func (s *Server) cardinalizeVerifyFinding(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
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

	var body struct {
		URL   string `json:"url"`
		Param string `json:"param"`
		Kind  string `json:"kind"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body)
	body.URL = strings.TrimSpace(body.URL)

	target, perr := url.Parse(body.URL)
	if perr != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		writeErr(w, 400, "검증하려면 쿼리 파라미터가 있는 http(s) 대상 URL이 필요합니다")
		return
	}
	if len(target.Query()) == 0 {
		writeErr(w, 400, "주입할 쿼리 파라미터가 있는 URL을 입력해 주세요")
		return
	}

	// resolve the validator kind: explicit > finding's vuln class
	kind := strings.TrimSpace(body.Kind)
	if kind == "" {
		if k, ok := probe.KindFor(f.VulnClass, ""); ok {
			kind = k
		}
	}
	if kind == "" {
		writeErr(w, 422, "이 발견의 취약점 클래스('"+f.VulnClass+"')에는 결정적 검증기가 없습니다")
		return
	}

	// fail-closed scope gate: the URL must be inside the finding's task scope.
	if !s.urlInFindingScope(f, body.URL) {
		writeErr(w, 403, "대상 URL이 이 발견의 작업 범위(scope) 밖입니다. 범위 내 URL만 검증할 수 있습니다")
		return
	}

	pt, ok := probe.TargetFromURL(body.URL, strings.TrimSpace(body.Param), "GET", nil)
	if !ok {
		writeErr(w, 400, "URL에서 주입 파라미터를 찾지 못했습니다")
		return
	}
	p, ok := probe.Build(kind, pt, probe.NewHTTPTool(0))
	if !ok {
		writeErr(w, 422, "검증기 종류를 해석할 수 없습니다: "+kind)
		return
	}

	store, _ := verification.NewEvidenceStore("")
	v := verification.NewVerifier(store, nil)
	hyp := models.NewFinding(f.Name, f.VulnClass, severityFromString(f.Severity), models.NewTarget(body.URL))
	graded, verr := v.Verify(*hyp, p, nil)
	if verr != nil {
		writeErr(w, 500, verr.Error())
		return
	}

	var evidence []map[string]any
	for _, eid := range graded.EvidenceIDs {
		if e, ok := store.Get(eid); ok {
			evidence = append(evidence, map[string]any{"id": e.ID, "kind": string(e.Kind), "summary": e.Summary})
		}
	}
	verdict := verifyVerdict{
		FindingID: idStr, Kind: kind, Target: body.URL, Param: pt.Param,
		Status: string(graded.Status), Confidence: graded.Confidence,
		Reproductions: graded.Reproductions, Detail: graded.Refutation,
		Evidence: evidence, VerifiedAt: time.Now().UTC(),
	}
	if graded.Status == models.StatusConfirmed {
		verdict.Detail = "검증기가 익스플로잇을 재현해 CONFIRMED로 확정했습니다"
	}
	findingVerdicts.put(idStr, verdict)
	writeJSON(w, 200, map[string]any{"verdict": verdict})
}

// urlInFindingScope reports whether rawURL falls within the finding's task scope,
// built from the task_scope rows into a Cardinalize ScopePolicy (fail-closed).
func (s *Server) urlInFindingScope(f *db.DBFinding, rawURL string) bool {
	if f.TaskID == nil {
		return false
	}
	scopes, err := s.m.pg.Assets().ListTaskScopeWithSources(*f.TaskID)
	if err != nil || len(scopes) == 0 {
		return false
	}
	var allow []string
	for _, ts := range scopes {
		switch ts.Kind {
		case "root_domain":
			if ts.Domain != "" {
				allow = append(allow, ts.Domain, "*."+ts.Domain)
			}
		case "subdomain":
			if ts.Domain != "" {
				allow = append(allow, ts.Domain)
			}
		case "ip":
			if v := firstNonEmptyStr(ts.Value, ts.Net); v != "" {
				allow = append(allow, v)
			}
		case "cidr":
			if ts.Net != "" {
				allow = append(allow, ts.Net)
			}
		}
	}
	if len(allow) == 0 {
		return false
	}
	policy := safety.NewScopePolicy("task", allow, nil)
	ok, _ := policy.IsInScope(models.NewTarget(rawURL))
	return ok
}

func firstNonEmptyStr(xs ...string) string {
	for _, x := range xs {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}

func severityFromString(s string) models.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return models.SeverityCritical
	case "high":
		return models.SeverityHigh
	case "medium":
		return models.SeverityMedium
	case "low":
		return models.SeverityLow
	default:
		return models.SeverityInfo
	}
}
