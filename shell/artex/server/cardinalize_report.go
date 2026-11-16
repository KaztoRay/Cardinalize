package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Cardinalize bug-bounty report export.
//
// Turns discovered vulnerabilities into a Markdown (.md) report ready for a
// bug-bounty submission. Two scopes:
//   - GET /api/cardinalize/findings/{id}/report  — one finding, as a submission draft
//   - GET /api/cardinalize/tasks/{id}/report      — every finding in a task, as one report
//
// The export is faithful to what was actually found: it carries the finding's own
// detailed report and evidence, and — when the operator ran a deterministic
// validator — the reproduced verdict. Findings that are not confirmed are exported
// with an explicit warning, and obvious noise (false positive / duplicate / ignored)
// is left out of the task-level roll-up, keeping low-signal reports from reaching a
// program.

// severityRank orders severities for the roll-up header (higher = more severe).
func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// excludedFromRollup is true for triage states that should not reach a program.
func excludedFromRollup(status string) bool {
	switch status {
	case db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored:
		return true
	}
	return false
}

// findingReportMarkdown renders one finding as a bug-bounty-ready Markdown document,
// folding in the cached deterministic verdict when one exists.
func findingReportMarkdown(f *db.DBFinding, v *verifyVerdict) string {
	title := strings.TrimSpace(f.Name)
	if title == "" {
		title = f.VulnClass
	}
	sev := strings.ToUpper(strings.TrimSpace(f.Severity))
	if sev == "" {
		sev = "INFO"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", sev, title)

	fmt.Fprintf(&b, "- **Finding ID:** #%d\n", f.ID)
	if strings.TrimSpace(f.VulnClass) != "" {
		fmt.Fprintf(&b, "- **Weakness:** %s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **Severity:** %s\n", sev)
	fmt.Fprintf(&b, "- **Triage status:** %s\n", f.Status)
	if strings.TrimSpace(f.TaskDescription) != "" {
		fmt.Fprintf(&b, "- **Engagement:** %s\n", strings.TrimSpace(f.TaskDescription))
	}
	if !f.CreatedAt.IsZero() {
		fmt.Fprintf(&b, "- **Discovered:** %s\n", f.CreatedAt.UTC().Format(time.RFC3339))
	}
	b.WriteString("\n")

	// Deterministic verification block, when the operator reproduced it.
	if v != nil {
		b.WriteString("## Verification (deterministic validator)\n\n")
		fmt.Fprintf(&b, "- **Validator:** %s\n", v.Kind)
		fmt.Fprintf(&b, "- **Verdict:** %s — confidence %.2f, reproduced %d×\n", strings.ToUpper(v.Status), v.Confidence, v.Reproductions)
		if strings.TrimSpace(v.Target) != "" {
			fmt.Fprintf(&b, "- **Reproduced against:** `%s`\n", v.Target)
		}
		if len(v.Evidence) > 0 {
			b.WriteString("- **Evidence:**\n")
			for _, e := range v.Evidence {
				fmt.Fprintf(&b, "  - `%v` %v: %v\n", e["id"], e["kind"], e["summary"])
			}
		}
		if v.Status != "confirmed" {
			b.WriteString("\n> ⚠ This finding did NOT pass deterministic confirmation. Verify it before submitting to a bug-bounty program.\n")
		}
		b.WriteString("\n")
	} else if f.Status != db.FindingConfirmed {
		b.WriteString("> ⚠ Not deterministically confirmed yet. Run the Cardinalize validator (Findings → 검증) before submitting.\n\n")
	}

	if s := strings.TrimSpace(f.Summary); s != "" {
		b.WriteString("## Summary\n\n")
		b.WriteString(s)
		b.WriteString("\n\n")
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## Details\n\n")
		b.WriteString(rep)
		b.WriteString("\n\n")
	}
	if ev := strings.TrimSpace(f.Evidence); ev != "" {
		b.WriteString("## Evidence\n\n")
		b.WriteString(ev)
		b.WriteString("\n\n")
	}

	b.WriteString("---\n")
	b.WriteString("_Exported by Cardinalize for bug-bounty submission. Confirm the program's scope and disclosure policy before sending; every claim should be backed by the evidence above._\n")
	return b.String()
}

// verdictFor returns the cached deterministic verdict for a finding id, if any.
func verdictFor(id int64) *verifyVerdict {
	if v, ok := findingVerdicts.get(strconv.FormatInt(id, 10)); ok {
		return &v
	}
	return nil
}

// writeMarkdownDownload serves md as a downloadable .md attachment.
func writeMarkdownDownload(w http.ResponseWriter, filename, md string) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) cardinalizeFindingReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	md := findingReportMarkdown(f, verdictFor(id))
	writeMarkdownDownload(w, fmt.Sprintf("cardinalize-finding-%d.md", id), md)
}

func (s *Server) cardinalizeTaskReport(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.PathValue("id"))
	if taskID == "" {
		writeErr(w, 400, "invalid task id")
		return
	}
	findings, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: taskID}, nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	// Roll-up: drop obvious noise, keep the rest ordered by severity (the query
	// already returns severity-desc, time-desc).
	kept := make([]*db.DBFinding, 0, len(findings))
	excluded := 0
	counts := map[string]int{}
	for _, f := range findings {
		if excludedFromRollup(f.Status) {
			excluded++
			continue
		}
		kept = append(kept, f)
		counts[strings.ToLower(strings.TrimSpace(f.Severity))]++
	}

	var b strings.Builder
	desc := ""
	if len(findings) > 0 {
		desc = strings.TrimSpace(findings[0].TaskDescription)
	}
	title := desc
	if title == "" {
		title = "Task " + taskID
	}
	fmt.Fprintf(&b, "# Cardinalize vulnerability report — %s\n\n", title)
	fmt.Fprintf(&b, "- **Reportable findings:** %d\n", len(kept))
	fmt.Fprintf(&b, "- **By severity:** critical %d · high %d · medium %d · low %d · info %d\n",
		counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"]+counts[""])
	if excluded > 0 {
		fmt.Fprintf(&b, "- **Excluded (false positive / duplicate / ignored):** %d\n", excluded)
	}
	fmt.Fprintf(&b, "- **Generated:** %s\n\n", time.Now().UTC().Format(time.RFC3339))

	if len(kept) == 0 {
		b.WriteString("_No reportable findings._\n")
		writeMarkdownDownload(w, fmt.Sprintf("cardinalize-task-%s-report.md", taskID), b.String())
		return
	}

	for _, f := range kept {
		b.WriteString("\n---\n\n")
		b.WriteString(findingReportMarkdown(f, verdictFor(f.ID)))
	}
	writeMarkdownDownload(w, fmt.Sprintf("cardinalize-task-%s-report.md", taskID), b.String())
}
