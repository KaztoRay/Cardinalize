package consulting

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

var sevOrder = map[models.Severity]int{
	models.SeverityCritical: 0, models.SeverityHigh: 1, models.SeverityMedium: 2,
	models.SeverityLow: 3, models.SeverityInfo: 4,
}
var sevLabel = map[models.Severity]string{
	models.SeverityCritical: "Critical", models.SeverityHigh: "High", models.SeverityMedium: "Medium",
	models.SeverityLow: "Low", models.SeverityInfo: "Informational",
}
var sevLabelOrder = []string{"Critical", "High", "Medium", "Low", "Informational"}

// ConsultingReport is the built deliverable: the Markdown plus headline metrics.
type ConsultingReport struct {
	EngagementID   string         `json:"engagement_id"`
	Client         string         `json:"client"`
	Markdown       string         `json:"markdown"`
	ConfirmedCount int            `json:"confirmed_count"`
	SeverityCounts map[string]int `json:"severity_counts"`
}

// ReportOptions carries the optional report inputs (nil/"" = sensible defaults).
type ReportOptions struct {
	Tracker    *RemediationTracker
	Mapper     *ComplianceMapper
	PreparedBy string
}

// BuildConsultingReport assembles a client-facing report from CONFIRMED findings.
// Only confirmed findings appear as vulnerabilities; plausible/unverified items are
// listed separately in the appendix. Deterministic — no LLM.
func BuildConsultingReport(findings []models.Finding, store *verification.EvidenceStore,
	engagementID, client string, opts ReportOptions) ConsultingReport {
	mapper := opts.Mapper
	if mapper == nil {
		mapper = NewComplianceMapper()
	}
	preparedBy := opts.PreparedBy
	if preparedBy == "" {
		preparedBy = "Cardinalize"
	}

	var confirmed []models.Finding
	for _, f := range findings {
		if f.Status == models.StatusConfirmed {
			confirmed = append(confirmed, f)
		}
	}
	sort.SliceStable(confirmed, func(i, j int) bool {
		return sevOrder[confirmed[i].Severity] < sevOrder[confirmed[j].Severity]
	})

	tracker := opts.Tracker
	if tracker == nil {
		tracker = TrackerFromFindings(confirmed, nil)
	}

	var unconfirmed []models.Finding
	for _, f := range findings {
		if f.Status == models.StatusPlausible || f.Status == models.StatusUnverified {
			unconfirmed = append(unconfirmed, f)
		}
	}

	sevCounts := map[string]int{}
	for _, lbl := range sevLabelOrder {
		sevCounts[lbl] = 0
	}
	for _, f := range confirmed {
		sevCounts[sevLabel[f.Severity]]++
	}

	var L []string
	L = append(L, header(engagementID, client, preparedBy)...)
	L = append(L, execSummary(confirmed, sevCounts)...)
	L = append(L, riskMatrix(sevCounts)...)
	L = append(L, findingsDetail(confirmed, store)...)
	L = append(L, complianceSection(confirmed, mapper)...)
	L = append(L, remediationRoadmap(confirmed, tracker)...)
	L = append(L, retestPlan(confirmed)...)
	L = append(L, appendixUnconfirmed(unconfirmed)...)

	return ConsultingReport{
		EngagementID:   engagementID,
		Client:         client,
		Markdown:       strings.Join(L, "\n") + "\n",
		ConfirmedCount: len(confirmed),
		SeverityCounts: sevCounts,
	}
}

func header(engagementID, client, preparedBy string) []string {
	return []string{
		"# Security Assessment Report — " + client,
		"",
		"- **Engagement**: `" + engagementID + "`",
		"- **Prepared by**: " + preparedBy,
		"- **Confidentiality**: This report contains sensitive security information. " +
			"Restrict distribution to authorized recipients.",
		"",
		"> Only **CONFIRMED** findings — each reproduced against observed evidence by " +
			"Cardinalize's verifier — are presented as vulnerabilities. Unconfirmed items are " +
			"listed separately in the appendix and are **not** vetted vulnerabilities.",
		"",
	}
}

func execSummary(confirmed []models.Finding, sevCounts map[string]int) []string {
	total := len(confirmed)
	var parts []string
	for _, s := range []string{"Critical", "High", "Medium", "Low"} {
		if sevCounts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", sevCounts[s], s))
		}
	}
	headline := strings.Join(parts, ", ")
	plural := "ies"
	if total == 1 {
		plural = "y"
	}
	line1 := fmt.Sprintf("Cardinalize confirmed **%d** vulnerabilit%s in scope", total, plural)
	if headline != "" {
		line1 += " (" + headline + ")."
	} else {
		line1 += "."
	}
	var line2 string
	if total > 0 {
		line2 = fmt.Sprintf("The highest-severity confirmed issue is rated **%s**.", sevLabel[confirmed[0].Severity])
	} else {
		line2 = "No vulnerabilities passed verification in this engagement."
	}
	return []string{
		"## Executive summary", "", line1, line2, "",
		"Each confirmed issue below carries reproducible evidence, indicative compliance " +
			"control references, and a prioritized remediation action. The remediation roadmap " +
			"orders fixes by severity-based SLA; the retest plan defines how each fix will be " +
			"re-verified.", "",
	}
}

func riskMatrix(sevCounts map[string]int) []string {
	L := []string{"## Risk overview", "", "| Severity | Confirmed |", "|----------|-----------|"}
	for _, s := range sevLabelOrder {
		L = append(L, fmt.Sprintf("| %s | %d |", s, sevCounts[s]))
	}
	return append(L, "")
}

func findingsDetail(confirmed []models.Finding, store *verification.EvidenceStore) []string {
	L := []string{"## Confirmed findings", ""}
	if len(confirmed) == 0 {
		return append(L, "_No findings passed verification._", "")
	}
	for n, f := range confirmed {
		class := "- **Class**: " + f.VulnClass
		if f.CWE != "" {
			class += " (" + f.CWE + ")"
		}
		L = append(L,
			fmt.Sprintf("### %d. [%s] %s", n+1, sevLabel[f.Severity], f.Title),
			"- **Target**: `"+f.Target.Value+"`",
			class,
			fmt.Sprintf("- **Verification**: %s, confidence %s, reproduced %d×",
				f.Status, strconv.FormatFloat(f.Confidence, 'g', -1, 64), f.Reproductions),
		)
		if f.CVSSVector != "" {
			L = append(L, "- **CVSS**: "+f.CVSSVector)
		}
		if refs := MapFinding(f); len(refs) > 0 {
			cites := make([]string, len(refs))
			for i, r := range refs {
				cites[i] = r.Cite()
			}
			L = append(L, "- **Compliance**: "+strings.Join(cites, "; "))
		}
		L = append(L, "- **Evidence**:")
		var evLines []string
		for _, eid := range f.EvidenceIDs {
			if e, ok := store.Get(eid); ok {
				evLines = append(evLines, fmt.Sprintf("  - `%s` %s: %s", e.ID, e.Kind, e.Summary))
			}
		}
		if len(evLines) == 0 {
			evLines = []string{"  - _none recorded_"}
		}
		L = append(L, evLines...)
		if len(f.ReproSteps) > 0 {
			L = append(L, "- **Reproduction**:")
			for i, s := range f.ReproSteps {
				L = append(L, fmt.Sprintf("  %d. %s", i+1, s))
			}
		}
		rem := f.Remediation
		if rem == "" {
			rem = "_see roadmap_"
		}
		L = append(L, "- **Remediation**: "+rem, "")
	}
	return L
}

func complianceSection(confirmed []models.Finding, mapper *ComplianceMapper) []string {
	L := []string{"## Compliance gap analysis", "", mapper.CoverageNote(), ""}
	gaps := mapper.AllGaps(confirmed)
	for _, fw := range mapper.Frameworks {
		gap := gaps[fw]
		if len(gap.ControlsWithFindings) == 0 {
			continue
		}
		L = append(L, "### "+fw, "", "| Control | Findings |", "|---------|----------|")
		ctrls := make([]string, 0, len(gap.ControlsWithFindings))
		for c := range gap.ControlsWithFindings {
			ctrls = append(ctrls, c)
		}
		sort.Strings(ctrls)
		for _, c := range ctrls {
			L = append(L, fmt.Sprintf("| %s | %d |", c, len(gap.ControlsWithFindings[c])))
		}
		L = append(L, "")
	}
	if len(mapper.Frameworks) > 0 {
		if unmapped := gaps[mapper.Frameworks[0]].UnmappedFindings; len(unmapped) > 0 {
			L = append(L, fmt.Sprintf("_%d confirmed finding(s) are outside the curated mapping table "+
				"and were not assigned a control (listed to avoid a guessed mapping)._", len(unmapped)), "")
		}
	}
	return L
}

func remediationRoadmap(confirmed []models.Finding, tracker *RemediationTracker) []string {
	L := []string{"## Remediation roadmap", "",
		"Fixes are prioritized by a severity-based SLA (Critical 7d · High 30d · Medium 90d · " +
			"Low 180d from the report date).", "",
		"| # | Finding | Severity | Target by | Owner |",
		"|---|---------|----------|-----------|-------|"}
	for n, f := range confirmed {
		item := tracker.Get(f.ID)
		due := "—"
		owner := "unassigned"
		if item != nil {
			if !item.DueDate.IsZero() {
				due = item.DueDate.Format("2006-01-02")
			}
			if item.Owner != "" {
				owner = item.Owner
			}
		}
		L = append(L, fmt.Sprintf("| %d | %s | %s | %s | %s |", n+1, f.Title, sevLabel[f.Severity], due, owner))
	}
	s := tracker.Summary(time.Time{})
	L = append(L, "", fmt.Sprintf("**Posture**: %d open / %d closed / %d overdue.", s.Open, s.Closed, s.Overdue), "")
	return L
}

func retestPlan(confirmed []models.Finding) []string {
	L := []string{"## Retest plan", "",
		"Each fix will be re-verified by Cardinalize using the same evidence-grounded procedure " +
			"that confirmed the finding. A fix is accepted only when the original attack no longer " +
			"reproduces (`retest_passed`); a reproduction marks it `retest_failed` and the item stays open.",
		""}
	for _, f := range confirmed {
		L = append(L, fmt.Sprintf("- [ ] Retest: %s (`%s`)", f.Title, f.Target.Value))
	}
	return append(L, "")
}

func appendixUnconfirmed(unconfirmed []models.Finding) []string {
	if len(unconfirmed) == 0 {
		return nil
	}
	L := []string{"## Appendix A — Unconfirmed items (NOT vetted vulnerabilities)", "",
		"These were surfaced by the engines but did **not** pass Cardinalize's verification. " +
			"They are provided for analyst awareness only.", ""}
	for _, f := range unconfirmed {
		L = append(L, fmt.Sprintf("- [%s] %s (%s) — `%s`", f.Status, f.Title, f.VulnClass, f.Target.Value))
	}
	return append(L, "")
}
