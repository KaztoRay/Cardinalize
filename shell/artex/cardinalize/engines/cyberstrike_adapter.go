package engines

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// CyberStrikeAdapter drives a headless CyberStrike server (AGPL-3.0-only).
//
// Integration model B (supervised): CyberStrike runs its own autonomous loop, so
// Cardinalize does NOT gate its sub-actions — it only points it at a guard-admitted
// target and captures its reported vulnerabilities as UNVERIFIED hypotheses that must
// pass Cardinalize's verifier before being reportable.
type CyberStrikeAdapter struct {
	Server     CyberStrikeServerAPI
	ProviderID string
	ModelID    string
	Agent      string
}

// NewCyberStrikeAdapter returns an adapter using the given server (nil = real server,
// started on first use). providerID/modelID are required to prompt the agent.
func NewCyberStrikeAdapter(server CyberStrikeServerAPI, providerID, modelID string) *CyberStrikeAdapter {
	agent := "cyberstrike"
	return &CyberStrikeAdapter{Server: server, ProviderID: providerID, ModelID: modelID, Agent: agent}
}

func (a *CyberStrikeAdapter) Name() string          { return "cyberstrike" }
func (a *CyberStrikeAdapter) SourceLicense() string { return "AGPL-3.0-only" }
func (a *CyberStrikeAdapter) SourceURL() string {
	return "https://github.com/CyberStrikeus/CyberStrike"
}

func (a *CyberStrikeAdapter) Available() bool {
	return binaryOnPath("cyberstrike") || engineDirPresent("CyberStrike")
}

func (a *CyberStrikeAdapter) Capabilities() []EngineCapability {
	return []EngineCapability{
		{Phase: models.PhaseRecon, ActionKinds: []string{"wstg_recon"}},
		{Phase: models.PhaseVulnHypothesis, ActionKinds: []string{"wstg", "scan"}},
		{Phase: models.PhaseExploit, ActionKinds: []string{"wstg_exploit"}},
	}
}

func (a *CyberStrikeAdapter) MakeProbe(models.Finding) verification.VerificationProbe { return nil }

func (a *CyberStrikeAdapter) server() (CyberStrikeServerAPI, error) {
	if a.Server != nil {
		return a.Server, nil
	}
	srv := NewCyberStrikeServer()
	if !srv.IsHealthy() {
		if err := srv.Start(); err != nil {
			return nil, err
		}
	}
	a.Server = srv
	return srv, nil
}

// Execute runs the CyberStrike agent against the admitted target and extracts any
// reported vulnerabilities as UNVERIFIED hypotheses.
func (a *CyberStrikeAdapter) Execute(action *models.Action) (EngineResult, error) {
	server, err := a.server()
	if err != nil {
		return EngineResult{}, fmt.Errorf("%w: %v", ErrEngineNotWired, err)
	}
	if !server.HasProvider() {
		return EngineResult{}, fmt.Errorf("%w: CyberStrike server has no LLM provider configured "+
			"(add a provider/API key under /config/providers)", ErrEngineNotWired)
	}
	if a.ProviderID == "" || a.ModelID == "" {
		return EngineResult{}, fmt.Errorf("%w: CyberStrike adapter needs provider_id and model_id to prompt the agent", ErrEngineNotWired)
	}

	sessionID, err := server.CreateSession()
	if err != nil {
		return EngineResult{OK: false, ActionID: action.ID, Detail: err.Error()}, nil
	}
	instruction, _ := action.Params["instruction"].(string)
	if instruction == "" {
		instruction = fmt.Sprintf("Authorized security test of %s. Find and prove vulnerabilities with "+
			"evidence; do not go out of scope.", action.Target.Value)
	}
	response, err := server.Prompt(sessionID, instruction, a.ProviderID, a.ModelID, a.Agent)
	if err != nil {
		return EngineResult{OK: false, ActionID: action.ID, Detail: err.Error()}, nil
	}
	messages, _ := server.Messages(sessionID)

	ev := models.NewEvidence(models.EvidenceCommandOutput,
		fmt.Sprintf("CyberStrike session %s agent response", sessionID))
	ev.SourceActionID = action.ID
	ev.Data = map[string]any{"response": response, "messages": messages}
	evidence := []models.Evidence{*ev}
	hypotheses := a.extractHypotheses(messages, action.Target)

	return EngineResult{
		OK:         true,
		ActionID:   action.ID,
		Evidence:   evidence,
		Hypotheses: hypotheses,
		Detail: fmt.Sprintf("cyberstrike agent run (session %s); %d hypotheses for verification",
			sessionID, len(hypotheses)),
	}, nil
}

func (a *CyberStrikeAdapter) extractHypotheses(messages []map[string]any, target models.Target) []models.Finding {
	var found []models.Finding
	for _, msg := range messages {
		parts, _ := msg["parts"].([]any)
		for _, p := range parts {
			part, ok := p.(map[string]any)
			if !ok {
				continue
			}
			vuln := partAsVuln(part)
			if vuln == nil {
				continue
			}
			title := firstStr(vuln, "title", "name")
			if title == "" {
				title = "CyberStrike finding"
			}
			vc := firstStr(vuln, "class", "type")
			if vc == "" {
				vc = "unknown"
			}
			hyp := firstStr(vuln, "description")
			if hyp == "" {
				hyp = fmt.Sprintf("%v", vuln)
			}
			f := models.NewFinding(title, vc, severityOf(asString(vuln["severity"])), target)
			f.CWE = asCWE(vuln["cwe"])
			f.Hypothesis = hyp
			f.CVSSVector = cvssOf(vuln["cvss"])
			found = append(found, *f)
		}
	}
	return found
}

func partAsVuln(part map[string]any) map[string]any {
	tool := strings.ToLower(firstStr(part, "tool", "name"))
	if strings.Contains(tool, "vuln") || strings.Contains(tool, "intel") {
		if state, ok := part["state"].(map[string]any); ok {
			if out, ok := state["output"].(map[string]any); ok {
				return out
			}
		}
	}
	if asString(part["type"]) == "vulnerability" {
		if data, ok := part["data"].(map[string]any); ok {
			return data
		}
	}
	return nil
}
