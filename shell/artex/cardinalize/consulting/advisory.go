package consulting

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// Completer runs one grounded completion (system + user prompts → answer). The real
// integration builds this from an LLM provider; tests inject a fake. Keeping the
// dependency as a function makes the advisor import- and test-clean.
type Completer func(system, user string) (string, error)

// AdvisorySystemPrompt is the anti-hallucination instruction the assistant runs under.
const AdvisorySystemPrompt = "You are Cardinalize's security advisory assistant for an authorized engagement. " +
	"Answer ONLY using the ENGAGEMENT DATA provided below. Rules:\n" +
	"1. Never invent vulnerabilities, hosts, or facts not present in the data.\n" +
	"2. Cite the finding IDs (find_...) you rely on, inline, in square brackets.\n" +
	"3. If the engagement data does not support an answer, say so plainly and suggest what " +
	"additional testing would be needed — do NOT speculate a vulnerability into existence.\n" +
	"4. Confirmed findings are vetted; unconfirmed items are hypotheses — never present an " +
	"unconfirmed item as a proven vulnerability.\n" +
	"5. Give practical, prioritized remediation advice aligned to severity."

// AdvisoryAnswer is the assistant's reply plus which findings it was given and cited.
type AdvisoryAnswer struct {
	Text              string   `json:"text"`
	CitedFindingIDs   []string `json:"cited_finding_ids"`
	ContextFindingIDs []string `json:"context_finding_ids"`
}

// AdvisoryAssistant answers security questions grounded strictly in one engagement's
// findings and evidence. It never decides whether a vulnerability exists — that stays
// with Cardinalize's deterministic verifier.
type AdvisoryAssistant struct {
	findings    []models.Finding
	store       *verification.EvidenceStore
	completer   Completer
	maxFindings int
}

// NewAdvisoryAssistant builds an assistant over the engagement's findings. store may
// be nil; maxFindings <= 0 uses the default (60).
func NewAdvisoryAssistant(findings []models.Finding, store *verification.EvidenceStore,
	completer Completer, maxFindings int) *AdvisoryAssistant {
	if maxFindings <= 0 {
		maxFindings = 60
	}
	return &AdvisoryAssistant{findings: findings, store: store, completer: completer, maxFindings: maxFindings}
}

var advisoryStatusRank = map[models.VerificationStatus]int{
	models.StatusConfirmed: 0, models.StatusPlausible: 1, models.StatusUnverified: 2, models.StatusRefuted: 3,
}

func (a *AdvisoryAssistant) context() (string, []string) {
	ranked := make([]models.Finding, len(a.findings))
	copy(ranked, a.findings)
	sort.SliceStable(ranked, func(i, j int) bool {
		return rankOf(ranked[i].Status) < rankOf(ranked[j].Status)
	})
	if len(ranked) > a.maxFindings {
		ranked = ranked[:a.maxFindings]
	}
	var lines []string
	var ids []string
	for _, f := range ranked {
		ids = append(ids, f.ID)
		line := fmt.Sprintf("- %s [%s] %s | class=%s", f.ID, f.Status, f.Title, f.VulnClass)
		if f.CWE != "" {
			line += " " + f.CWE
		}
		line += fmt.Sprintf(" | severity=%s | target=%s", f.Severity, f.Target.Value)
		lines = append(lines, line)
		if f.Hypothesis != "" {
			lines = append(lines, "    claim: "+truncate(f.Hypothesis, 400))
		}
		if a.store != nil {
			for i, eid := range f.EvidenceIDs {
				if i >= 3 {
					break
				}
				if e, ok := a.store.Get(eid); ok {
					lines = append(lines, fmt.Sprintf("    evidence %s: %s", e.ID, truncate(e.Summary, 200)))
				}
			}
		}
	}
	text := strings.Join(lines, "\n")
	if text == "" {
		text = "(no findings in this engagement)"
	}
	return text, ids
}

func rankOf(s models.VerificationStatus) int {
	if r, ok := advisoryStatusRank[s]; ok {
		return r
	}
	return 9
}

// Ask answers a question grounded in the engagement data, returning the cited and
// available finding ids.
func (a *AdvisoryAssistant) Ask(question string) (AdvisoryAnswer, error) {
	if a.completer == nil {
		return AdvisoryAnswer{}, fmt.Errorf("AdvisoryAssistant needs a completer")
	}
	context, ids := a.context()
	user := "ENGAGEMENT DATA:\n" + context + "\n\nQUESTION:\n" + question
	answer, err := a.completer(AdvisorySystemPrompt, user)
	if err != nil {
		return AdvisoryAnswer{}, err
	}
	var cited []string
	for _, id := range ids {
		if strings.Contains(answer, id) {
			cited = append(cited, id)
		}
	}
	return AdvisoryAnswer{Text: answer, CitedFindingIDs: cited, ContextFindingIDs: ids}, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
