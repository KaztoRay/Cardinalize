package engines

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// StrixAdapter wraps the strix Dockerized agent sandbox (Apache-2.0).
//
// Integration model B (supervised sandbox): strix owns its own agent loop, so
// Cardinalize does NOT gate its sub-actions. It only ever points strix at a target
// the safety guard already admitted (scope at the input boundary) and re-runs every
// reported vulnerability through Cardinalize's verifier (anti-hallucination at the
// output boundary). Every strix vuln becomes an UNVERIFIED hypothesis — never a
// trusted finding.
type StrixAdapter struct {
	Runner StrixExecutor // injectable; nil = a real StrixRunner built on first use
}

// NewStrixAdapter returns an adapter using the given executor (nil = real runner).
func NewStrixAdapter(runner StrixExecutor) *StrixAdapter { return &StrixAdapter{Runner: runner} }

func (a *StrixAdapter) Name() string          { return "strix" }
func (a *StrixAdapter) SourceLicense() string { return "Apache-2.0" }
func (a *StrixAdapter) SourceURL() string     { return "https://github.com/usestrix/strix" }

func (a *StrixAdapter) Available() bool {
	return binaryOnPath("strix") || engineDirPresent("strix") || endpointEnv("STRIX_SSH") != ""
}

func (a *StrixAdapter) Capabilities() []EngineCapability {
	return []EngineCapability{
		{Phase: models.PhaseRecon, ActionKinds: []string{"crawl", "fingerprint", "scan"}},
		{Phase: models.PhaseExploit, ActionKinds: []string{"poc", "xss", "sqli", "ssrf", "idor", "scan"}},
		{Phase: models.PhaseVerify, ActionKinds: []string{"poc_rerun"}},
	}
}

func (a *StrixAdapter) MakeProbe(models.Finding) verification.VerificationProbe { return nil }

func (a *StrixAdapter) runner() StrixExecutor {
	if a.Runner != nil {
		return a.Runner
	}
	a.Runner = NewStrixRunner()
	return a.Runner
}

// Execute runs the strix sandbox against the action's target and returns UNVERIFIED
// hypotheses for every vulnerability strix reports.
func (a *StrixAdapter) Execute(action *models.Action) (EngineResult, error) {
	runner := a.runner()
	if !runner.Available() {
		return EngineResult{}, fmt.Errorf("%w: strix CLI not on PATH and STRIX_SSH not set "+
			"(install usestrix/strix, needs Docker, or point STRIX_SSH at a Docker host)", ErrEngineNotWired)
	}
	if !runner.HasLLM() {
		return EngineResult{}, fmt.Errorf("%w: strix has no LLM configured (set STRIX_LLM "+
			"and the matching provider key)", ErrEngineNotWired)
	}

	instruction, _ := action.Params["instruction"].(string)
	failOn, _ := action.Params["fail_on"].(string)
	result, err := runner.Run(action.Target.Value, instruction, failOn)
	if err != nil {
		return EngineResult{OK: false, ActionID: action.ID, Detail: err.Error()}, nil
	}

	runEv := models.NewEvidence(models.EvidenceCommandOutput,
		fmt.Sprintf("strix run %s against %s", result.RunName, result.Target))
	runEv.SourceActionID = action.ID
	runEv.Data = map[string]any{
		"run_name":    result.RunName,
		"run_record":  result.RunRecord,
		"sarif":       result.SARIF,
		"stdout_tail": result.StdoutTail,
	}
	evidence := []models.Evidence{*runEv}
	hypotheses := a.toHypotheses(result.Vulnerabilities, action.Target, action.ID, &evidence)

	return EngineResult{
		OK:         true,
		ActionID:   action.ID,
		Evidence:   evidence,
		Hypotheses: hypotheses,
		Detail: fmt.Sprintf("strix sandbox run %s; %d UNVERIFIED hypotheses queued for "+
			"Cardinalize verification", result.RunName, len(hypotheses)),
	}, nil
}

func (a *StrixAdapter) toHypotheses(vulns []map[string]any, target models.Target,
	actionID string, evidence *[]models.Evidence) []models.Finding {
	var found []models.Finding
	for _, v := range vulns {
		var evidenceIDs []string
		if proof, ok := v["evidence"]; ok && proof != nil && proof != "" {
			title := firstStr(v, "title", "id")
			if title == "" {
				title = "finding"
			}
			ev := models.NewEvidence(models.EvidencePOCResult, "strix evidence for "+title)
			ev.SourceActionID = actionID
			ev.Data = map[string]any{"evidence": proof, "strix_vuln_id": v["id"]}
			*evidence = append(*evidence, *ev)
			evidenceIDs = []string{ev.ID}
		}
		title := firstStr(v, "title")
		if title == "" {
			title = "strix finding"
		}
		f := models.NewFinding(title, vulnClass(v), severityOf(asString(v["severity"])), target)
		f.CWE = asCWE(v["cwe"])
		f.Hypothesis = firstStr(v, "description", "title")
		f.CVSSVector = cvssOf(v["cvss"])
		f.EvidenceIDs = evidenceIDs
		found = append(found, *f)
	}
	return found
}

// --- field helpers (shared by adapters) ---

func asString(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case bool:
		return strconv.FormatBool(t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := asString(m[k]); s != "" {
			return s
		}
	}
	return ""
}

func vulnClass(v map[string]any) string {
	s := firstStr(v, "class", "type", "cwe")
	if s == "" {
		s = "unknown"
	}
	return strings.ToLower(s)
}

func asCWE(value any) string {
	if value == nil {
		return ""
	}
	s := asString(value)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(s), "CWE-") {
		return strings.ToUpper(s)
	}
	if _, err := strconv.Atoi(s); err == nil {
		return "CWE-" + s
	}
	return s
}

func cvssOf(value any) string {
	if value == nil {
		return ""
	}
	s := asString(value)
	if strings.HasPrefix(strings.ToUpper(s), "CVSS:") {
		return s
	}
	return ""
}

func severityOf(value string) models.Severity {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "info", "informational":
		return models.SeverityInfo
	case "low":
		return models.SeverityLow
	case "medium", "moderate":
		return models.SeverityMedium
	case "high":
		return models.SeverityHigh
	case "critical":
		return models.SeverityCritical
	default:
		return models.SeverityInfo
	}
}
