// Package reporting builds a concise engagement report. Only CONFIRMED findings are
// presented as vulnerabilities; PLAUSIBLE/UNVERIFIED are listed separately and clearly
// labeled, and REFUTED are omitted — keeping false positives out of the headline.
//
// Go port of the Python cardinalize.reporting. (The richer client deliverable lives in
// cardinalize/consulting; this is the lightweight internal report.)
package reporting

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

var sevOrder = map[models.Severity]int{
	models.SeverityCritical: 0, models.SeverityHigh: 1, models.SeverityMedium: 2,
	models.SeverityLow: 3, models.SeverityInfo: 4,
}

// BuildReport renders a Markdown engagement report.
func BuildReport(findings []models.Finding, store *verification.EvidenceStore,
	engagementID string, includeUnconfirmed bool) string {
	var confirmed, plausible, unverified []models.Finding
	for _, f := range findings {
		switch f.Status {
		case models.StatusConfirmed:
			confirmed = append(confirmed, f)
		case models.StatusPlausible:
			plausible = append(plausible, f)
		case models.StatusUnverified:
			unverified = append(unverified, f)
		}
	}
	sort.SliceStable(confirmed, func(i, j int) bool { return sevOrder[confirmed[i].Severity] < sevOrder[confirmed[j].Severity] })

	lines := []string{
		"# Cardinalize engagement report — " + engagementID,
		"",
		fmt.Sprintf("- Confirmed vulnerabilities: **%d**", len(confirmed)),
		fmt.Sprintf("- Plausible (not confirmed): %d", len(plausible)),
		fmt.Sprintf("- Unverified hypotheses: %d", len(unverified)),
		"",
		"## Confirmed findings",
		"",
	}
	if len(confirmed) == 0 {
		lines = append(lines, "_No findings passed verification._")
	}
	for _, f := range confirmed {
		lines = append(lines, findingBlock(f, store)...)
	}
	if includeUnconfirmed && (len(plausible) > 0 || len(unverified) > 0) {
		lines = append(lines, "", "## Not confirmed (for analyst review — NOT vetted)", "")
		for _, f := range append(append([]models.Finding{}, plausible...), unverified...) {
			lines = append(lines, fmt.Sprintf("- [%s] %s (%s, conf=%s) — %s",
				f.Status, f.Title, f.VulnClass, strconv.FormatFloat(f.Confidence, 'g', -1, 64), f.Target.Value))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func findingBlock(f models.Finding, store *verification.EvidenceStore) []string {
	var ev []string
	if store != nil {
		for _, eid := range f.EvidenceIDs {
			if e, ok := store.Get(eid); ok {
				ev = append(ev, fmt.Sprintf("  - `%s` %s: %s", e.ID, e.Kind, e.Summary))
			}
		}
	}
	class := f.VulnClass
	if f.CWE != "" {
		class += " (" + f.CWE + ")"
	}
	block := []string{
		fmt.Sprintf("### [%s] %s", strings.ToUpper(string(f.Severity)), f.Title),
		"- Target: `" + f.Target.Value + "`",
		"- Class: " + class,
		fmt.Sprintf("- Verification: %s, confidence %s, reproduced %d×",
			f.Status, strconv.FormatFloat(f.Confidence, 'g', -1, 64), f.Reproductions),
	}
	if f.CVSSVector != "" {
		block = append(block, "- CVSS: "+f.CVSSVector)
	}
	block = append(block, "- Evidence:")
	if len(ev) == 0 {
		ev = []string{"  - _none_"}
	}
	block = append(block, ev...)
	if f.Remediation != "" {
		block = append(block, "- Remediation: "+f.Remediation)
	}
	return append(block, "")
}
