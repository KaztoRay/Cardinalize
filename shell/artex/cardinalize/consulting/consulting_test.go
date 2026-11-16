package consulting

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

func confirmed(title, vulnClass string, sev models.Severity, cwe string, evIDs ...string) models.Finding {
	f := models.NewFinding(title, vulnClass, sev, models.NewTarget("shop.example.com"))
	f.CWE = cwe
	f.Status = models.StatusConfirmed
	f.Confidence = 0.95
	f.Reproductions = 3
	if evIDs != nil {
		f.EvidenceIDs = evIDs
	}
	return *f
}

// -- compliance --
func TestMapFindingByCWE(t *testing.T) {
	refs := MapFinding(confirmed("SQLi", "sqli", models.SeverityHigh, "CWE-89"))
	var hasTop10, hasASVS bool
	for _, r := range refs {
		if r.Framework == "owasp_top10_2021" && r.ControlID == "A03:2021" {
			hasTop10 = true
		}
		if r.Framework == "owasp_asvs_40" {
			hasASVS = true
		}
	}
	if !hasTop10 || !hasASVS {
		t.Fatalf("CWE-89 should map to A03:2021 + ASVS, got %v", refs)
	}
}

func TestMapFindingByClassWithoutCWE(t *testing.T) {
	refs := MapFinding(confirmed("Reflected XSS", "xss", models.SeverityMedium, ""))
	found := false
	for _, r := range refs {
		if r.ControlID == "A03:2021" {
			found = true
		}
	}
	if !found {
		t.Fatal("xss class without CWE should still map via alias")
	}
}

func TestUnmappedClassNotGuessed(t *testing.T) {
	if refs := MapFinding(confirmed("Weird", "quantum_entanglement", models.SeverityLow, "")); refs != nil {
		t.Fatalf("unknown class must not be guessed, got %v", refs)
	}
}

func TestGapAnalysisCounts(t *testing.T) {
	findings := []models.Finding{
		confirmed("SQLi", "sqli", models.SeverityHigh, "CWE-89"),
		confirmed("XSS", "xss", models.SeverityMedium, "CWE-79"),
		confirmed("Mystery", "mystery", models.SeverityLow, ""),
	}
	gap, err := NewComplianceMapper().GapAnalysis(findings, "owasp_top10_2021")
	if err != nil {
		t.Fatal(err)
	}
	if len(gap.ControlsWithFindings["A03:2021"]) != 2 {
		t.Fatalf("A03 should have 2 findings, got %d", len(gap.ControlsWithFindings["A03:2021"]))
	}
	if len(gap.UnmappedFindings) != 1 {
		t.Fatalf("1 unmapped expected, got %d", len(gap.UnmappedFindings))
	}
}

// -- remediation --
func TestSLADueDatesBySeverity(t *testing.T) {
	tr := NewRemediationTracker(nil)
	crit := tr.Add(confirmed("c", "sqli", models.SeverityCritical, ""), "")
	low := tr.Add(confirmed("l", "xss", models.SeverityLow, ""), "")
	if !crit.DueDate.Equal(crit.OpenedOn.AddDate(0, 0, 7)) {
		t.Fatal("critical SLA should be 7 days")
	}
	if !low.DueDate.Equal(low.OpenedOn.AddDate(0, 0, 180)) {
		t.Fatal("low SLA should be 180 days")
	}
}

func TestOverdueAndRetestSummary(t *testing.T) {
	tr := NewRemediationTracker(nil)
	f1 := confirmed("c", "sqli", models.SeverityCritical, "")
	f2 := confirmed("h", "xss", models.SeverityHigh, "")
	i1 := tr.Add(f1, "")
	tr.Add(f2, "")
	i1.OpenedOn = today().AddDate(0, 0, -30)
	i1.DueDate = today().AddDate(0, 0, -23)
	tr.SetStatus(f2.ID, RemRetestPassed, "fix holds")
	s := tr.Summary(time.Time{})
	if s.Total != 2 || s.Overdue != 1 || s.Closed != 1 {
		t.Fatalf("summary off: %+v", s)
	}
	if s.RetestPassRate == nil || *s.RetestPassRate != 1.0 {
		t.Fatalf("retest pass rate should be 1.0, got %v", s.RetestPassRate)
	}
}

// -- report --
func TestConsultingReportOnlyConfirmedInHeadline(t *testing.T) {
	store, _ := verification.NewEvidenceStore("")
	ev := models.NewEvidence(models.EvidenceHTTPExchange, "' OR 1=1 dumped rows")
	id, _ := store.Add(*ev)
	conf := confirmed("SQLi in id", "sqli", models.SeverityCritical, "CWE-89", id)
	unverified := models.NewFinding("Maybe SSRF", "ssrf", models.SeverityHigh, models.NewTarget("shop.example.com"))

	rep := BuildConsultingReport([]models.Finding{conf, *unverified}, store, "eng_1", "Acme Corp", ReportOptions{})
	md := rep.Markdown
	if rep.ConfirmedCount != 1 {
		t.Fatalf("confirmed count = %d, want 1", rep.ConfirmedCount)
	}
	for _, want := range []string{"Acme Corp", "Executive summary", "A03:2021", "Remediation roadmap", "Retest plan", "Maybe SSRF", "Appendix A"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q", want)
		}
	}
	if strings.Index(md, "Confirmed findings") >= strings.Index(md, "Maybe SSRF") {
		t.Fatal("unconfirmed item must appear only in the appendix, after confirmed findings")
	}
}

// -- advisory --
func TestAdvisoryGroundedAndCites(t *testing.T) {
	var captured struct{ system, user string }
	fake := func(system, user string) (string, error) {
		captured.system, captured.user = system, user
		var fid string
		for _, ln := range strings.Split(user, "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "- find_") {
				fid = strings.Fields(strings.TrimSpace(ln))[1]
				break
			}
		}
		if fid == "" {
			fid = "find_x"
		}
		return "The confirmed SQL injection [" + fid + "] is the top priority; parameterize queries.", nil
	}
	f := confirmed("SQLi in id", "sqli", models.SeverityCritical, "CWE-89")
	adv := NewAdvisoryAssistant([]models.Finding{f}, nil, fake, 0)
	ans, err := adv.Ask("What should we fix first?")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(captured.user, "ENGAGEMENT DATA") {
		t.Fatal("user prompt should contain the engagement data")
	}
	if !strings.Contains(captured.system, "Never invent") {
		t.Fatal("system prompt should carry the anti-hallucination rule")
	}
	if !containsID(ans.ContextFindingIDs, f.ID) || !containsID(ans.CitedFindingIDs, f.ID) {
		t.Fatalf("answer should ground+cite the real finding; ctx=%v cited=%v", ans.ContextFindingIDs, ans.CitedFindingIDs)
	}
}

func containsID(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
