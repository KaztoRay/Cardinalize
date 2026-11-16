package safety

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
)

func activeEngagement() EngagementAuthorization {
	now := time.Now().UTC()
	return EngagementAuthorization{
		EngagementID:      "eng_1",
		Client:            "Acme",
		AuthorizedBy:      "ciso@acme",
		AuthorizationRef:  "SOW-2026-001",
		ScopeName:         "default",
		ValidFrom:         now.Add(-time.Hour),
		ValidUntil:        now.Add(time.Hour),
		PreauthorizedRisk: []models.RiskTier{models.RiskActive},
	}
}

// ----- scope -----
func TestScopeGlobAndApex(t *testing.T) {
	p := NewScopePolicy("p", []string{"*.example.com", "example.com"}, nil)
	for _, h := range []string{"a.example.com", "https://a.example.com/x", "example.com"} {
		if ok, _ := p.IsInScope(models.NewTarget(h)); !ok {
			t.Fatalf("%s should be in scope", h)
		}
	}
	if ok, _ := p.IsInScope(models.NewTarget("evil.com")); ok {
		t.Fatal("evil.com must be default-denied")
	}
}

func TestScopeDenyBeatsAllow(t *testing.T) {
	p := NewScopePolicy("p", []string{"*.example.com"}, []string{"secret.example.com"})
	if ok, _ := p.IsInScope(models.NewTarget("secret.example.com")); ok {
		t.Fatal("deny rule must win over allow")
	}
	if ok, _ := p.IsInScope(models.NewTarget("ok.example.com")); !ok {
		t.Fatal("non-denied subdomain should be allowed")
	}
}

func TestScopeCIDRAndIP(t *testing.T) {
	p := NewScopePolicy("p", []string{"10.0.0.0/8", "203.0.113.5"}, nil)
	if ok, _ := p.IsInScope(models.NewTarget("10.1.2.3")); !ok {
		t.Fatal("10.1.2.3 in 10/8 should be allowed")
	}
	if ok, _ := p.IsInScope(models.NewTarget("203.0.113.5")); !ok {
		t.Fatal("exact ip should be allowed")
	}
	if ok, _ := p.IsInScope(models.NewTarget("11.0.0.1")); ok {
		t.Fatal("ip outside cidr must be denied")
	}
}

func TestActionProhibitions(t *testing.T) {
	p := ScopePolicy{Name: "p", ProhibitedActionKinds: []string{"nmap"}, ProhibitedRisk: []string{"exploit"}}
	if ok, _ := p.ActionAllowed("nmap", "active"); ok {
		t.Fatal("prohibited kind must be refused")
	}
	if ok, _ := p.ActionAllowed("http_request", "exploit"); ok {
		t.Fatal("prohibited risk must be refused")
	}
	if ok, _ := p.ActionAllowed("http_request", "active"); !ok {
		t.Fatal("non-prohibited action should pass")
	}
}

// ----- authorization -----
func TestEngagementWindowAndSigning(t *testing.T) {
	e := activeEngagement()
	if ok, _ := e.IsActive(time.Time{}); !ok {
		t.Fatal("engagement should be active")
	}
	e.AuthorizationRef = "  "
	if ok, _ := e.IsActive(time.Time{}); ok {
		t.Fatal("unsigned engagement must be inactive")
	}
	e = activeEngagement()
	e.ValidUntil = time.Now().UTC().Add(-time.Minute)
	if ok, _ := e.IsActive(time.Time{}); ok {
		t.Fatal("expired engagement must be inactive")
	}
}

func TestPreauthorizes(t *testing.T) {
	e := activeEngagement() // preauth = active
	if !e.Preauthorizes(models.RiskPassive) || !e.Preauthorizes(models.RiskActive) {
		t.Fatal("passive/active should be pre-authorized")
	}
	if e.Preauthorizes(models.RiskExploit) {
		t.Fatal("exploit must not be pre-authorized")
	}
}

// ----- approval -----
func TestApprovalGate(t *testing.T) {
	e := activeEngagement()
	gate := NewApprovalGate(nil) // auto-deny
	passive := models.NewAction("strix", "dns", models.RiskPassive, models.NewTarget("x"))
	if !gate.Evaluate(passive, e).Approved {
		t.Fatal("pre-authorized passive should auto-approve")
	}
	exploit := models.NewAction("strix", "poc", models.RiskExploit, models.NewTarget("x"))
	if gate.Evaluate(exploit, e).Approved {
		t.Fatal("exploit must be denied by auto-deny backend")
	}
	cb := NewApprovalGate(CallbackBackend{Fn: func(*models.Action, string) bool { return true }})
	if !cb.Evaluate(exploit, e).Approved {
		t.Fatal("callback approving should approve")
	}
}

// ----- audit -----
func TestAuditChainIntactAndTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := a.Record("test.event", map[string]any{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	if ok, msg := a.Verify(); !ok {
		t.Fatalf("fresh chain should verify: %s", msg)
	}
	// tamper: flip a byte in the middle
	data, _ := os.ReadFile(path)
	data[len(data)/2] ^= 0x20
	_ = os.WriteFile(path, data, 0o600)
	if ok, _ := a.Verify(); ok {
		t.Fatal("tampered chain must fail verification")
	}
}

func TestAuditResumesAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a1, _ := NewAuditLog(path)
	_, _ = a1.Record("e1", map[string]any{"a": 1})
	a2, _ := NewAuditLog(path) // reopen, should pick up tail hash
	_, _ = a2.Record("e2", map[string]any{"b": 2})
	if ok, msg := a2.Verify(); !ok {
		t.Fatalf("chain across reopen should verify: %s", msg)
	}
}

// ----- guard end-to-end -----
func guardWith(t *testing.T, backend ApprovalBackend) *SafetyGuard {
	t.Helper()
	scope := NewScopePolicy("default", []string{"*.example.com"}, []string{"prod.example.com"})
	audit, err := NewAuditLog(filepath.Join(t.TempDir(), "a.log"))
	if err != nil {
		t.Fatal(err)
	}
	return NewSafetyGuard(scope, activeEngagement(), NewApprovalGate(backend), audit)
}

func TestGuardAllowsPreauthorizedInScope(t *testing.T) {
	g := guardWith(t, nil)
	a := models.NewAction("strix", "crawl", models.RiskActive, models.NewTarget("app.example.com"))
	d := g.Authorize(a)
	if !d.Allowed {
		t.Fatalf("should allow: %+v", d)
	}
	if ok, msg := g.Audit.Verify(); !ok {
		t.Fatalf("audit should verify: %s", msg)
	}
}

func TestGuardFailClosedOrdering(t *testing.T) {
	g := guardWith(t, nil)
	// out of scope
	d := g.Authorize(models.NewAction("strix", "crawl", models.RiskActive, models.NewTarget("evil.com")))
	if d.Allowed || d.Stage != "scope" {
		t.Fatalf("expected scope denial, got %+v", d)
	}
	// deny rule
	d = g.Authorize(models.NewAction("strix", "crawl", models.RiskActive, models.NewTarget("prod.example.com")))
	if d.Allowed || d.Stage != "scope" {
		t.Fatalf("expected deny-rule scope denial, got %+v", d)
	}
	// in scope but exploit tier -> approval stage denies (auto-deny)
	d = g.Authorize(models.NewAction("strix", "poc", models.RiskExploit, models.NewTarget("app.example.com")))
	if d.Allowed || d.Stage != "approval" {
		t.Fatalf("expected approval denial, got %+v", d)
	}
	if err := d.Err(); err == nil {
		t.Fatal("denied decision should return an error")
	}
}

func TestGuardProhibitionStageFirst(t *testing.T) {
	scope := NewScopePolicy("p", []string{"*.example.com"}, nil)
	scope.ProhibitedActionKinds = []string{"nmap"}
	audit, _ := NewAuditLog(filepath.Join(t.TempDir(), "a.log"))
	g := NewSafetyGuard(scope, activeEngagement(), NewApprovalGate(nil), audit)
	d := g.Authorize(models.NewAction("strix", "nmap", models.RiskActive, models.NewTarget("app.example.com")))
	if d.Allowed || d.Stage != "prohibition" {
		t.Fatalf("expected prohibition denial first, got %+v", d)
	}
}
