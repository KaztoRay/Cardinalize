package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cardinalize/bugbounty"
	"github.com/Autumn-27/artex/cardinalize/models"
)

func activeConfig(t *testing.T) *EngagementConfig {
	t.Helper()
	now := time.Now().UTC()
	return &EngagementConfig{
		Engagement: EngagementBlock{
			EngagementID: "eng_1", Client: "Acme", AuthorizedBy: "ciso",
			AuthorizationRef: "SOW-1", ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour),
			PreauthorizedRisk: []string{"active"},
		},
		Scope:   &ScopeBlock{Name: "default", Allow: []string{"*.example.com"}, Deny: []string{"prod.example.com"}},
		Targets: []string{"app.example.com", "evil.com"},
		RunDir:  t.TempDir(),
	}
}

func TestResolvedScopeBugbountyWins(t *testing.T) {
	cfg := activeConfig(t)
	cfg.Bugbounty = &bugbounty.BountyProgram{Platform: "h1", Name: "p", InScope: []string{"*.bb.com"}}
	sp, err := cfg.ResolvedScope()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sp.Name, "bugbounty:") {
		t.Fatalf("bugbounty should win, got scope %q", sp.Name)
	}
}

func TestOrchestratorGatesScope(t *testing.T) {
	o, err := NewOrchestrator(activeConfig(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	// out-of-scope action is denied at the scope stage, never reaching an engine
	deny := models.NewAction("strix", "scan", models.RiskActive, models.NewTarget("evil.com"))
	res := o.Dispatch(deny)
	if res.Decision.Allowed || res.Decision.Stage != "scope" {
		t.Fatalf("out-of-scope action should be denied at scope, got %+v", res.Decision)
	}
	if res.EngineResult != nil {
		t.Fatal("denied action must not reach an engine")
	}
	// in-scope, pre-authorized action passes the guard (engine then reports not-wired)
	allow := models.NewAction("strix", "scan", models.RiskActive, models.NewTarget("app.example.com"))
	res = o.Dispatch(allow)
	if !res.Decision.Allowed {
		t.Fatalf("in-scope pre-authorized action should pass the guard, got %+v", res.Decision)
	}
}

func TestPreflightAndScopeCheck(t *testing.T) {
	o, err := NewOrchestrator(activeConfig(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	pf := o.Preflight()
	if !pf.AuthorizationActive || !pf.AuditIntact {
		t.Fatalf("preflight should be active + audit intact: %+v", pf)
	}
	if pf.TargetCount != 2 {
		t.Fatalf("target count = %d, want 2", pf.TargetCount)
	}
	checks := o.ScopeCheck()
	var app, evil bool
	for _, c := range checks {
		if c.Target == "app.example.com" && c.Allowed {
			app = true
		}
		if c.Target == "evil.com" && !c.Allowed {
			evil = true
		}
	}
	if !app || !evil {
		t.Fatalf("scope check wrong: %+v", checks)
	}
}

// --- parallel verification wired to the built-in probes ---
func sqliVulnServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case strings.Contains(id, "OR '1'='1"):
			io.WriteString(w, "rows: "+strings.Repeat("[row]", 50))
		case strings.Contains(id, "AND '1'='2"):
			io.WriteString(w, "rows: ")
		case strings.Contains(id, "'"):
			io.WriteString(w, "Error: you have an error in your SQL syntax")
		default:
			io.WriteString(w, "rows: [row]")
		}
	}))
}

func orchForProbe(t *testing.T) *Orchestrator {
	t.Helper()
	now := time.Now().UTC()
	cfg := &EngagementConfig{
		Engagement: EngagementBlock{
			EngagementID: "eng_p", Client: "Acme", AuthorizedBy: "ciso", AuthorizationRef: "SOW-1",
			ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour),
			PreauthorizedRisk: []string{"exploit"},
		},
		Scope:  &ScopeBlock{Name: "default", Allow: []string{"127.0.0.1", "::1"}},
		RunDir: t.TempDir(),
	}
	o, err := NewOrchestrator(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestVerifyParallelConfirmsViaProbe(t *testing.T) {
	s := sqliVulnServer()
	defer s.Close()
	o := orchForProbe(t)

	findings := make([]models.Finding, 5)
	for i := range findings {
		f := models.NewFinding("SQLi in id", "sqli", models.SeverityHigh, models.NewTarget(s.URL+"/sqli?id=1"))
		findings[i] = *f
	}
	graded := o.VerifyParallel(findings, "")
	if len(graded) != 5 {
		t.Fatalf("expected 5 graded, got %d", len(graded))
	}
	for i, g := range graded {
		if g.Status != models.StatusConfirmed || !g.IsReportable() {
			t.Fatalf("finding %d should be CONFIRMED via the probe, got %s", i, g.Status)
		}
	}
}

func TestDispatchParallelGatesEach(t *testing.T) {
	o := orchForProbe(t) // scope allows only 127.0.0.1/::1
	actions := []*models.Action{
		models.NewAction("strix", "scan", models.RiskActive, models.NewTarget("127.0.0.1")),
		models.NewAction("strix", "scan", models.RiskActive, models.NewTarget("8.8.8.8")), // out of scope
	}
	res := o.DispatchParallel(actions)
	if res[1].Decision.Allowed {
		t.Fatal("out-of-scope action must be denied even in parallel dispatch")
	}
	if !res[0].Decision.Allowed {
		t.Fatalf("in-scope action should pass the guard: %+v", res[0].Decision)
	}
}
