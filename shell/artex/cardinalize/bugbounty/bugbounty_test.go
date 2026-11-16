package bugbounty

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

func TestToScopePolicyDerivesProhibitions(t *testing.T) {
	p := BountyProgram{
		Platform: "hackerone", Name: "acme",
		InScope:    []string{"*.acme.com"},
		OutOfScope: []string{"admin.acme.com"},
		Rules:      ProgramRules{NoDoS: true, NoSocialEngineering: true, ProhibitedRisk: []string{"exploit"}},
	}
	sp := p.ToScopePolicy()
	if sp.Name != "bugbounty:hackerone:acme" {
		t.Fatalf("name = %q", sp.Name)
	}
	if ok, _ := sp.IsInScope(models.NewTarget("x.acme.com")); !ok {
		t.Fatal("in-scope host should be allowed")
	}
	if ok, _ := sp.IsInScope(models.NewTarget("admin.acme.com")); ok {
		t.Fatal("out-of-scope host should be denied")
	}
	if ok, _ := sp.ActionAllowed("dos", "active"); ok {
		t.Fatal("no_dos should prohibit 'dos'")
	}
	if ok, _ := sp.ActionAllowed("http_request", "exploit"); ok {
		t.Fatal("exploit risk should be prohibited")
	}
}

func TestDraftRefusesUnconfirmed(t *testing.T) {
	store, _ := verification.NewEvidenceStore("")
	f := models.NewFinding("SQLi", "sqli", models.SeverityHigh, models.NewTarget("x"))
	if _, err := DraftSubmission(*f, store, "acme"); err == nil {
		t.Fatal("drafting an unconfirmed finding must be refused")
	}
}

func TestDraftConfirmed(t *testing.T) {
	store, _ := verification.NewEvidenceStore("")
	ev := models.NewEvidence(models.EvidencePOCResult, "' OR 1=1 dumped rows")
	id, _ := store.Add(*ev)
	f := models.NewFinding("SQLi in id", "sqli", models.SeverityCritical, models.NewTarget("shop.example.com"))
	f.Status = models.StatusConfirmed
	f.CWE = "CWE-89"
	f.EvidenceIDs = []string{id}
	d, err := DraftSubmission(*f, store, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Markdown, "CWE-89") || !strings.Contains(d.Markdown, "shop.example.com") {
		t.Fatal("submission should include the finding details + evidence")
	}
	if !strings.HasPrefix(d.Title, "[CRITICAL]") {
		t.Fatalf("title = %q", d.Title)
	}
}
