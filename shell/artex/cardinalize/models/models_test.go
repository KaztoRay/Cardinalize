package models

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNewIDsArePrefixedAndUnique(t *testing.T) {
	a := NewAction("strix", "port_scan", RiskActive, NewTarget("example.com"))
	b := NewAction("strix", "port_scan", RiskActive, NewTarget("example.com"))
	if !strings.HasPrefix(a.ID, "act_") {
		t.Fatalf("action id missing prefix: %q", a.ID)
	}
	if a.ID == b.ID {
		t.Fatalf("ids collided: %q", a.ID)
	}
	if a.Phase != PhaseRecon {
		t.Fatalf("default phase = %q, want recon", a.Phase)
	}
	if a.Params == nil {
		t.Fatal("params should be non-nil")
	}
	if a.CreatedAt.IsZero() {
		t.Fatal("created_at not set")
	}
}

func TestRiskTierLevelOrdering(t *testing.T) {
	if !(RiskPassive.Level() < RiskActive.Level() &&
		RiskActive.Level() < RiskIntrusive.Level() &&
		RiskIntrusive.Level() < RiskExploit.Level()) {
		t.Fatal("risk tiers not strictly ordered")
	}
	if RiskTier("bogus").Valid() {
		t.Fatal("unknown tier reported valid")
	}
}

func TestSeverityRankOrdering(t *testing.T) {
	order := []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
	for i := 1; i < len(order); i++ {
		if order[i-1].Rank() >= order[i].Rank() {
			t.Fatalf("severity %s not < %s", order[i-1], order[i])
		}
	}
}

func TestEvidenceSealedIsDeterministicAndTamperEvident(t *testing.T) {
	e := NewEvidence(EvidenceHTTPExchange, "' OR 1=1 dumped rows")
	e.Data["status"] = 200
	e.Data["marker"] = "root:x:0:0"
	s1 := e.Sealed()
	s2 := e.Sealed()
	if s1.SHA256 == "" {
		t.Fatal("seal produced empty hash")
	}
	if s1.SHA256 != s2.SHA256 {
		t.Fatal("seal not deterministic")
	}
	// tampering with the summary changes the hash
	tampered := e
	tampered.Summary = "nothing to see"
	if tampered.Sealed().SHA256 == s1.SHA256 {
		t.Fatal("hash did not change after tampering with summary")
	}
	// Sealed must not mutate the receiver
	if e.SHA256 != "" {
		t.Fatal("Sealed mutated the original evidence")
	}
}

func TestFindingDefaultsAndReportable(t *testing.T) {
	f := NewFinding("SQLi in id", "sqli", SeverityHigh, NewTarget("shop.example.com"))
	if f.Status != StatusUnverified {
		t.Fatalf("new finding status = %q, want unverified", f.Status)
	}
	if f.IsReportable() {
		t.Fatal("unverified finding must not be reportable")
	}
	f.Status = StatusConfirmed
	if !f.IsReportable() {
		t.Fatal("confirmed finding must be reportable")
	}
}

func TestFindingJSONRoundTrip(t *testing.T) {
	f := NewFinding("XSS", "xss", SeverityMedium, NewTarget("a.example.com"))
	f.CWE = "CWE-79"
	f.EvidenceIDs = []string{"ev_1"}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"vuln_class":"xss"`) {
		t.Fatalf("unexpected json: %s", raw)
	}
	var back Finding
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.CWE != "CWE-79" || back.VulnClass != "xss" {
		t.Fatalf("round trip lost data: %+v", back)
	}
}
