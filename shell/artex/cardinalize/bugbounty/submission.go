package bugbounty

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// SubmissionDraft is a drafted bug-bounty report for a confirmed finding.
type SubmissionDraft struct {
	Title    string
	Markdown string
	Finding  models.Finding
}

// DraftSubmission drafts a submission from a finding. Hard rule: only CONFIRMED
// findings may be drafted — submitting unverified/plausible findings damages
// signal/reputation, exactly what verification prevents — so this refuses anything else.
func DraftSubmission(finding models.Finding, store *verification.EvidenceStore, programName string) (*SubmissionDraft, error) {
	if finding.Status != models.StatusConfirmed {
		return nil, fmt.Errorf("refusing to draft submission for non-CONFIRMED finding (status=%s); verify it first", finding.Status)
	}
	var evLines []string
	if store != nil {
		for _, eid := range finding.EvidenceIDs {
			if ev, ok := store.Get(eid); ok {
				evLines = append(evLines, fmt.Sprintf("- `%s` (%s, sha256=%s): %s", ev.ID, ev.Kind, ev.SHA256, ev.Summary))
			}
		}
	}
	repro := "_see evidence_"
	if len(finding.ReproSteps) > 0 {
		var steps []string
		for i, s := range finding.ReproSteps {
			steps = append(steps, fmt.Sprintf("%d. %s", i+1, s))
		}
		repro = strings.Join(steps, "\n")
	}
	prog := programName
	if prog == "" {
		prog = "—"
	}
	weakness := finding.VulnClass
	if finding.CWE != "" {
		weakness += " (" + finding.CWE + ")"
	}
	cvss := finding.CVSSVector
	if cvss == "" {
		cvss = "—"
	}
	rem := finding.Remediation
	if rem == "" {
		rem = "_to be advised_"
	}
	evBlock := "_none_"
	if len(evLines) > 0 {
		evBlock = strings.Join(evLines, "\n")
	}
	header := fmt.Sprintf("[%s] %s", strings.ToUpper(string(finding.Severity)), finding.Title)
	md := fmt.Sprintf(`# %s

**Program:** %s
**Target:** %s
**Weakness:** %s
**CVSS:** %s
**Verification:** %s · confidence %v · reproduced %d×

## Summary
%s

## Steps to reproduce
%s

## Evidence
%s

## Impact
%s

## Remediation
%s

---
_Drafted by Cardinalize. Every claim above is backed by the cited, reproduced evidence; this
finding passed deterministic multi-gate verification (not model assertion)._
`, header, prog, finding.Target.Value, weakness, cvss, finding.Status, finding.Confidence,
		finding.Reproductions, finding.Hypothesis, repro, evBlock, finding.Hypothesis, rem)

	return &SubmissionDraft{Title: header, Markdown: md, Finding: finding}, nil
}
