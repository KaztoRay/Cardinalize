package engines

import (
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// artexDiscarded are ARTEX finding statuses that mean "nothing actionable".
var artexDiscarded = map[string]bool{"false_positive": true, "ignored": true, "duplicate": true}

// ArtexAdapter wraps a running ARTEX instance (AGPL-3.0 + usage restrictions) as a
// dual-graph exploration engine with defensive (blue-team) linkage.
//
// Cardinalize creates a task, pins the admitted target into ARTEX's own scope (defence
// in depth), starts the planner, then pulls the exploration-graph findings. Although
// ARTEX grades its own findings, Cardinalize does NOT trust that grade — every finding
// is imported as an UNVERIFIED hypothesis and must pass Cardinalize's verifier. ARTEX's
// defensive artifacts (Sigma/Suricata) are captured as evidence.
type ArtexAdapter struct {
	Client       ArtexAPI
	PollInterval time.Duration
	MaxWait      time.Duration
}

// NewArtexAdapter returns an adapter using the given client (nil = real client).
func NewArtexAdapter(client ArtexAPI) *ArtexAdapter {
	return &ArtexAdapter{Client: client, PollInterval: 10 * time.Second, MaxWait: 30 * time.Minute}
}

func (a *ArtexAdapter) Name() string { return "artex" }
func (a *ArtexAdapter) SourceLicense() string {
	return "AGPL-3.0 (+usage restrictions: authorized & defensive/research only)"
}
func (a *ArtexAdapter) SourceURL() string { return "https://github.com/KaztoRay/artex-ko-plus" }

func (a *ArtexAdapter) Available() bool {
	return endpointEnv("ARTEX_API_URL") != "" || engineDirPresent("artex")
}

func (a *ArtexAdapter) Capabilities() []EngineCapability {
	return []EngineCapability{
		{Phase: models.PhaseRecon, ActionKinds: []string{"job", "task"}},
		{Phase: models.PhaseVulnHypothesis, ActionKinds: []string{"job", "task"}},
		{Phase: models.PhaseVerify, ActionKinds: []string{"closed_loop"}},
		{Phase: models.PhaseReport, ActionKinds: []string{"defensive_artifacts"}},
	}
}

func (a *ArtexAdapter) MakeProbe(models.Finding) verification.VerificationProbe { return nil }

func (a *ArtexAdapter) client() ArtexAPI {
	if a.Client != nil {
		return a.Client
	}
	a.Client = NewArtexClient()
	return a.Client
}

// Execute creates an ARTEX task for the admitted target, starts the planner, and
// imports every finding as an UNVERIFIED hypothesis (ARTEX self-grading ignored).
func (a *ArtexAdapter) Execute(action *models.Action) (EngineResult, error) {
	client := a.client()
	if !client.IsReachable() {
		return EngineResult{}, fmt.Errorf("%w: no running ARTEX instance reachable (set ARTEX_API_URL, "+
			"default http://127.0.0.1:8787, and a credential ARTEX_TOKEN or ARTEX_PASSWORD)", ErrEngineNotWired)
	}

	target := action.Target.Value
	goal, _ := action.Params["goal"].(string)
	if goal == "" {
		goal = fmt.Sprintf("Authorized assessment of %s: find and prove vulnerabilities with evidence. Stay in scope.", target)
	}
	description, _ := action.Params["description"].(string)
	if description == "" {
		description = "Cardinalize task: " + target
	}

	task, err := client.CreateTask(description, goal, "cardinalize:"+target)
	if err != nil {
		return EngineResult{OK: false, ActionID: action.ID, Detail: err.Error()}, nil
	}
	taskID := asString(task["id"])

	// Defence in depth: pin the admitted target into ARTEX's own scope guard too
	// (best-effort; Cardinalize already gated the target).
	_ = client.AddScope(taskID, target, "allow")
	_ = client.Control(taskID, "start")

	findingsRaw := a.waitForFindings(client, taskID)

	runEv := models.NewEvidence(models.EvidenceCommandOutput, fmt.Sprintf("ARTEX task %s (%s)", taskID, target))
	runEv.SourceActionID = action.ID
	runEv.Data = map[string]any{"task": task, "findings_count": len(findingsRaw)}
	evidence := []models.Evidence{*runEv}
	hypotheses := a.toHypotheses(client, findingsRaw, action.Target, action.ID, &evidence)

	return EngineResult{
		OK:         true,
		ActionID:   action.ID,
		Evidence:   evidence,
		Hypotheses: hypotheses,
		Detail: fmt.Sprintf("ARTEX task %s; %d UNVERIFIED hypotheses (ARTEX self-grading ignored) "+
			"queued for Cardinalize verification", taskID, len(hypotheses)),
	}, nil
}

func (a *ArtexAdapter) waitForFindings(client ArtexAPI, taskID string) []map[string]any {
	deadline := time.Now().Add(a.MaxWait)
	var findings []map[string]any
	for {
		task, _ := client.GetTask(taskID)
		findings, _ = client.ListFindings(taskID)
		status := strings.ToLower(asString(task["status"]))
		if status == "done" || status == "failed" || !time.Now().Before(deadline) {
			break
		}
		if a.PollInterval > 0 {
			time.Sleep(a.PollInterval)
		}
	}
	return findings
}

func (a *ArtexAdapter) toHypotheses(client ArtexAPI, findings []map[string]any, target models.Target,
	actionID string, evidence *[]models.Evidence) []models.Finding {
	var found []models.Finding
	for _, f := range findings {
		if artexDiscarded[strings.ToLower(asString(f["status"]))] {
			continue
		}
		fid := asString(f["id"])
		var evidenceIDs []string

		if proof, ok := f["evidence"]; ok && proof != nil && proof != "" {
			name := firstStr(f, "name")
			if name == "" {
				name = fid
			}
			ev := models.NewEvidence(models.EvidenceHTTPExchange, "ARTEX evidence for "+name)
			ev.SourceActionID = actionID
			ev.Data = map[string]any{"evidence": proof, "artex_finding_id": fid}
			*evidence = append(*evidence, *ev)
			evidenceIDs = append(evidenceIDs, ev.ID)
		}

		if defense := safeDefense(client, fid); len(defense) > 0 {
			dev := models.NewEvidence(models.EvidenceNote, "ARTEX defensive artifacts for "+fid)
			dev.SourceActionID = actionID
			dev.Data = map[string]any{"defense": defense, "artex_finding_id": fid}
			*evidence = append(*evidence, *dev)
			evidenceIDs = append(evidenceIDs, dev.ID)
		}

		title := firstStr(f, "name", "vulnclass")
		if title == "" {
			title = "ARTEX finding"
		}
		vc := firstStr(f, "vulnclass", "type")
		if vc == "" {
			vc = "unknown"
		}
		fn := models.NewFinding(title, strings.ToLower(vc), severityOf(asString(f["severity"])), target)
		fn.Hypothesis = firstStr(f, "summary", "name")
		fn.EvidenceIDs = evidenceIDs
		found = append(found, *fn)
	}
	return found
}

func safeDefense(client ArtexAPI, fid string) map[string]any {
	if fid == "" {
		return nil
	}
	return client.GetFindingDefense(fid)
}
