package engines

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// PentagiAdapter wraps the Pentagi multi-agent orchestration stack (MIT).
//
// Integration model B (supervised): Pentagi runs its own autonomous loop, so
// Cardinalize points it only at a guard-admitted target and re-verifies everything it
// reports. Pentagi emits a narrative task tree (free-text Task.result), so each
// completed task's result becomes a single UNVERIFIED hypothesis carrying the
// narrative as its claim.
type PentagiAdapter struct {
	Client        PentagiAPI
	ModelProvider string
	PollInterval  time.Duration
	MaxWait       time.Duration
}

// NewPentagiAdapter returns an adapter using the given client (nil = real client).
func NewPentagiAdapter(client PentagiAPI) *PentagiAdapter {
	provider := os.Getenv("PENTAGI_PROVIDER")
	if provider == "" {
		provider = "anthropic"
	}
	return &PentagiAdapter{
		Client:        client,
		ModelProvider: provider,
		PollInterval:  10 * time.Second,
		MaxWait:       30 * time.Minute,
	}
}

func (a *PentagiAdapter) Name() string          { return "pentagi" }
func (a *PentagiAdapter) SourceLicense() string { return "MIT" }
func (a *PentagiAdapter) SourceURL() string     { return "https://github.com/vxcontrol/pentagi" }

func (a *PentagiAdapter) Available() bool {
	return endpointEnv("PENTAGI_URL") != "" || endpointEnv("PENTAGI_GRAPHQL_URL") != "" ||
		engineDirPresent("pentagi")
}

func (a *PentagiAdapter) Capabilities() []EngineCapability {
	return []EngineCapability{
		{Phase: models.PhaseRecon, ActionKinds: []string{"flow"}},
		{Phase: models.PhaseAttackPath, ActionKinds: []string{"flow"}},
		{Phase: models.PhaseExploit, ActionKinds: []string{"flow"}},
	}
}

func (a *PentagiAdapter) MakeProbe(models.Finding) verification.VerificationProbe { return nil }

func (a *PentagiAdapter) client() PentagiAPI {
	if a.Client != nil {
		return a.Client
	}
	a.Client = NewPentagiClient()
	return a.Client
}

// Execute starts a Pentagi flow for the admitted target, polls to a terminal status,
// and surfaces each completed task's narrative result as an UNVERIFIED hypothesis.
func (a *PentagiAdapter) Execute(action *models.Action) (EngineResult, error) {
	client := a.client()
	if !client.IsReachable() {
		return EngineResult{}, fmt.Errorf("%w: no running Pentagi stack reachable (set PENTAGI_URL "+
			"to a running backend, default https://127.0.0.1:8443, with credentials)", ErrEngineNotWired)
	}

	instruction, _ := action.Params["instruction"].(string)
	if instruction == "" {
		instruction = fmt.Sprintf("Authorized security assessment of %s. Enumerate, find and prove "+
			"vulnerabilities with concrete evidence. Stay strictly in scope.", action.Target.Value)
	}
	provider, _ := action.Params["model_provider"].(string)
	if provider == "" {
		provider = a.ModelProvider
	}

	flow, err := client.CreateFlow(provider, instruction)
	if err != nil {
		return EngineResult{OK: false, ActionID: action.ID, Detail: err.Error()}, nil
	}
	flowID := asString(flow["id"])
	tasks := a.waitForFlow(client, flowID)

	runEv := models.NewEvidence(models.EvidenceCommandOutput, fmt.Sprintf("pentagi flow %s task tree", flowID))
	runEv.SourceActionID = action.ID
	runEv.Data = map[string]any{"flow": flow, "tasks": tasks}
	evidence := []models.Evidence{*runEv}
	hypotheses := a.toHypotheses(tasks, action.Target, action.ID, &evidence)

	return EngineResult{
		OK:         true,
		ActionID:   action.ID,
		Evidence:   evidence,
		Hypotheses: hypotheses,
		Detail: fmt.Sprintf("pentagi flow %s (%d tasks); %d UNVERIFIED hypotheses queued for "+
			"Cardinalize verification", flowID, len(tasks), len(hypotheses)),
	}, nil
}

func (a *PentagiAdapter) waitForFlow(client PentagiAPI, flowID string) []map[string]any {
	deadline := time.Now().Add(a.MaxWait)
	var tasks []map[string]any
	for {
		flow, _ := client.GetFlow(flowID)
		tasks, _ = client.GetTasks(flowID)
		status := strings.ToLower(asString(flow["status"]))
		if pentagiTerminalStatuses[status] || !time.Now().Before(deadline) {
			break
		}
		if a.PollInterval > 0 {
			time.Sleep(a.PollInterval)
		}
	}
	return tasks
}

func (a *PentagiAdapter) toHypotheses(tasks []map[string]any, target models.Target,
	actionID string, evidence *[]models.Evidence) []models.Finding {
	var found []models.Finding
	for _, task := range tasks {
		resultText := strings.TrimSpace(asString(task["result"]))
		if resultText == "" {
			continue
		}
		label := firstStr(task, "title", "id")
		ev := models.NewEvidence(models.EvidenceNote, "pentagi task result: "+label)
		ev.SourceActionID = actionID
		ev.Data = map[string]any{"task_id": task["id"], "result": resultText, "subtasks": task["subtasks"]}
		*evidence = append(*evidence, *ev)

		title := firstStr(task, "title")
		if title == "" {
			title = "pentagi finding"
		}
		f := models.NewFinding(title, "unknown", models.SeverityInfo, target)
		f.Hypothesis = resultText
		f.EvidenceIDs = []string{ev.ID}
		found = append(found, *f)
	}
	return found
}
