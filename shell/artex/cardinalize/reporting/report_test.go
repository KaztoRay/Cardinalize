package reporting

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

func TestBuildReportConfirmedOnlyInHeadline(t *testing.T) {
	store, _ := verification.NewEvidenceStore("")
	ev := models.NewEvidence(models.EvidenceHTTPExchange, "dumped rows")
	id, _ := store.Add(*ev)

	conf := models.NewFinding("SQLi", "sqli", models.SeverityCritical, models.NewTarget("shop.example.com"))
	conf.Status = models.StatusConfirmed
	conf.CWE = "CWE-89"
	conf.EvidenceIDs = []string{id}

	plaus := models.NewFinding("Maybe SSRF", "ssrf", models.SeverityHigh, models.NewTarget("shop.example.com"))
	plaus.Status = models.StatusPlausible

	refuted := models.NewFinding("Bogus", "xss", models.SeverityLow, models.NewTarget("shop.example.com"))
	refuted.Status = models.StatusRefuted

	md := BuildReport([]models.Finding{*conf, *plaus, *refuted}, store, "eng_1", true)
	if !strings.Contains(md, "Confirmed vulnerabilities: **1**") {
		t.Fatal("headline should count only confirmed")
	}
	if !strings.Contains(md, "Maybe SSRF") {
		t.Fatal("plausible should appear in the not-confirmed section")
	}
	if strings.Contains(md, "Bogus") {
		t.Fatal("refuted findings must be omitted entirely")
	}
	if strings.Index(md, "Confirmed findings") >= strings.Index(md, "Maybe SSRF") {
		t.Fatal("plausible should come after the confirmed section")
	}
}
