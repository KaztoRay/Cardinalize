package engines

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/cardinalize/models"
)

type fakeArtex struct {
	reachable  bool
	statuses   []string
	findings   []map[string]any
	defense    map[string]any
	created    map[string]string
	scoped     [][3]string
	controlled [][2]string
}

func (f *fakeArtex) IsReachable() bool { return f.reachable }
func (f *fakeArtex) CreateTask(description, goal, name string) (map[string]any, error) {
	f.created = map[string]string{"description": description, "goal": goal, "name": name}
	return map[string]any{"id": "task_9", "status": "created"}, nil
}
func (f *fakeArtex) AddScope(taskID, host, kind string) error {
	f.scoped = append(f.scoped, [3]string{taskID, host, kind})
	return nil
}
func (f *fakeArtex) Control(taskID, action string) error {
	f.controlled = append(f.controlled, [2]string{taskID, action})
	return nil
}
func (f *fakeArtex) GetTask(taskID string) (map[string]any, error) {
	status := "done"
	if len(f.statuses) > 0 {
		status = f.statuses[0]
		f.statuses = f.statuses[1:]
	}
	return map[string]any{"id": taskID, "status": status}, nil
}
func (f *fakeArtex) ListFindings(string) ([]map[string]any, error) { return f.findings, nil }
func (f *fakeArtex) GetFindingDefense(string) map[string]any       { return f.defense }

func artexAction() *models.Action {
	a := models.NewAction("artex", "task", models.RiskIntrusive, models.NewTarget("shop.example.com"))
	a.Phase = models.PhaseVulnHypothesis
	return a
}

func TestArtexUnreachableDegrades(t *testing.T) {
	ad := NewArtexAdapter(&fakeArtex{reachable: false})
	if _, err := ad.Execute(artexAction()); !errors.Is(err, ErrEngineNotWired) {
		t.Fatalf("expected ErrEngineNotWired, got %v", err)
	}
}

func TestArtexCreatesScopedTaskAndImportsUnverified(t *testing.T) {
	findings := []map[string]any{
		{"id": "f1", "name": "Stored XSS in profile", "vulnclass": "xss", "severity": "high",
			"status": "confirmed", "summary": "name field renders unescaped",
			"evidence": "<script>alert(1)</script> persisted and executed"},
		{"id": "f2", "name": "dupe", "severity": "low", "status": "duplicate"},
	}
	client := &fakeArtex{reachable: true, statuses: []string{"done"}, findings: findings,
		defense: map[string]any{"sigma": "rule..."}}
	ad := NewArtexAdapter(client)
	ad.PollInterval = 0
	res, err := ad.Execute(artexAction())
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatal("result should be ok")
	}
	if client.created == nil {
		t.Fatal("task should be created")
	}
	if len(client.scoped) != 1 || client.scoped[0] != [3]string{"task_9", "shop.example.com", "allow"} {
		t.Fatalf("admitted target should be pinned into ARTEX scope, got %v", client.scoped)
	}
	if len(client.controlled) != 1 || client.controlled[0] != [2]string{"task_9", "start"} {
		t.Fatalf("planner should be started, got %v", client.controlled)
	}
	if len(res.Hypotheses) != 1 {
		t.Fatalf("only the non-discarded finding should import, got %d", len(res.Hypotheses))
	}
	h := res.Hypotheses[0]
	if h.VulnClass != "xss" || h.Severity != models.SeverityHigh {
		t.Fatalf("unexpected hypothesis %+v", h)
	}
	if h.Status != models.StatusUnverified || h.IsReportable() {
		t.Fatal("ARTEX 'confirmed' must be imported UNVERIFIED, not reportable")
	}
	if len(h.EvidenceIDs) == 0 {
		t.Fatal("evidence should be cited")
	}
	var hasHTTP, hasDefenseNote bool
	for _, e := range res.Evidence {
		if e.Kind == models.EvidenceHTTPExchange {
			hasHTTP = true
		}
		if e.Kind == models.EvidenceNote {
			if _, ok := e.Data["defense"]; ok {
				hasDefenseNote = true
			}
		}
	}
	if !hasHTTP || !hasDefenseNote {
		t.Fatal("both the HTTP evidence and the defensive-artifact note should be captured")
	}
}

func TestArtexDiscardedSkipped(t *testing.T) {
	findings := []map[string]any{
		{"id": "f1", "name": "fp", "severity": "medium", "status": "false_positive"},
		{"id": "f2", "name": "ign", "severity": "low", "status": "ignored"},
	}
	ad := NewArtexAdapter(&fakeArtex{reachable: true, findings: findings})
	ad.PollInterval = 0
	res, err := ad.Execute(artexAction())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hypotheses) != 0 {
		t.Fatalf("discarded findings must be skipped, got %d", len(res.Hypotheses))
	}
}
