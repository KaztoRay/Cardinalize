package engines

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/cardinalize/models"
)

type fakeStrixRunner struct {
	avail  bool
	llm    bool
	result StrixRunResult
	err    error
	ran    [][3]string
}

func (f *fakeStrixRunner) Available() bool { return f.avail }
func (f *fakeStrixRunner) HasLLM() bool    { return f.llm }
func (f *fakeStrixRunner) Run(target, instruction, failOn string) (StrixRunResult, error) {
	f.ran = append(f.ran, [3]string{target, instruction, failOn})
	if f.err != nil {
		return StrixRunResult{}, f.err
	}
	return f.result, nil
}

func strixAction(params map[string]any) *models.Action {
	a := models.NewAction("strix", "scan", models.RiskExploit, models.NewTarget("app.example.com"))
	a.Phase = models.PhaseExploit
	if params != nil {
		a.Params = params
	}
	return a
}

func TestStrixUnavailableDegrades(t *testing.T) {
	ad := NewStrixAdapter(&fakeStrixRunner{avail: false, llm: true})
	if _, err := ad.Execute(strixAction(nil)); !errors.Is(err, ErrEngineNotWired) {
		t.Fatalf("expected ErrEngineNotWired, got %v", err)
	}
}

func TestStrixNoLLMDegrades(t *testing.T) {
	ad := NewStrixAdapter(&fakeStrixRunner{avail: true, llm: false})
	if _, err := ad.Execute(strixAction(nil)); !errors.Is(err, ErrEngineNotWired) {
		t.Fatalf("expected ErrEngineNotWired, got %v", err)
	}
}

func TestStrixExtractsUnverifiedHypotheses(t *testing.T) {
	runner := &fakeStrixRunner{avail: true, llm: true, result: StrixRunResult{
		RunName: "cardinalize-abc123",
		Target:  "app.example.com",
		Vulnerabilities: []map[string]any{{
			"id":          "vuln_1",
			"title":       "SQL injection in id param",
			"description": "id param concatenated into query",
			"severity":    "high",
			"cwe":         "89",
			"cvss":        "7.5",
			"evidence":    "' OR 1=1-- returned all rows (HTTP 200, 1043 rows)",
		}},
		SARIF:     map[string]any{"version": "2.1.0"},
		RunRecord: map[string]any{"status": "completed"},
	}}
	ad := NewStrixAdapter(runner)
	res, err := ad.Execute(strixAction(map[string]any{"instruction": "focus on auth", "fail_on": "high"}))
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatal("result should be ok")
	}
	if len(runner.ran) != 1 || runner.ran[0] != [3]string{"app.example.com", "focus on auth", "high"} {
		t.Fatalf("runner should be called with admitted target+params, got %v", runner.ran)
	}
	if len(res.Hypotheses) != 1 {
		t.Fatalf("expected 1 hypothesis, got %d", len(res.Hypotheses))
	}
	h := res.Hypotheses[0]
	if h.CWE != "CWE-89" {
		t.Fatalf("cwe = %q, want CWE-89", h.CWE)
	}
	if h.Severity != models.SeverityHigh {
		t.Fatalf("severity = %q, want high", h.Severity)
	}
	if h.Status != models.StatusUnverified || h.IsReportable() {
		t.Fatal("hypothesis must be UNVERIFIED and not reportable")
	}
	if len(h.EvidenceIDs) == 0 {
		t.Fatal("strix evidence should be cited")
	}
	var pocID string
	for _, e := range res.Evidence {
		if e.Kind == models.EvidencePOCResult {
			pocID = e.ID
		}
	}
	if pocID == "" || !containsStr(h.EvidenceIDs, pocID) {
		t.Fatal("a POC_RESULT evidence should exist and be cited by the hypothesis")
	}
}

func TestStrixEmptyRunNoHypotheses(t *testing.T) {
	ad := NewStrixAdapter(&fakeStrixRunner{avail: true, llm: true,
		result: StrixRunResult{RunName: "r", Target: "app.example.com"}})
	res, err := ad.Execute(strixAction(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || len(res.Hypotheses) != 0 {
		t.Fatalf("expected ok with no hypotheses, got ok=%v n=%d", res.OK, len(res.Hypotheses))
	}
	hasCmd := false
	for _, e := range res.Evidence {
		if e.Kind == models.EvidenceCommandOutput {
			hasCmd = true
		}
	}
	if !hasCmd {
		t.Fatal("the run itself should be captured as command-output evidence")
	}
}

func containsStr(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
