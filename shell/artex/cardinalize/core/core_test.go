package core

import (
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
