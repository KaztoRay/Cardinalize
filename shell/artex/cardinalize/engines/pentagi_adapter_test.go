package engines

import (
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cardinalize/models"
)

type fakePentagi struct {
	reachable bool
	statuses  []string
	tasks     []map[string]any
	created   [][2]string
}

func (f *fakePentagi) IsReachable() bool { return f.reachable }
func (f *fakePentagi) CreateFlow(provider, input string) (map[string]any, error) {
	f.created = append(f.created, [2]string{provider, input})
	return map[string]any{"id": "flow_1", "title": "t", "status": "running"}, nil
}
func (f *fakePentagi) GetFlow(string) (map[string]any, error) {
	status := "finished"
	if len(f.statuses) > 0 {
		status = f.statuses[0]
		f.statuses = f.statuses[1:]
	}
	return map[string]any{"id": "flow_1", "status": status}, nil
}
func (f *fakePentagi) GetTasks(string) ([]map[string]any, error) { return f.tasks, nil }

func pentagiAction() *models.Action {
	a := models.NewAction("pentagi", "flow", models.RiskIntrusive, models.NewTarget("app.example.com"))
	a.Phase = models.PhaseExploit
	return a
}

func TestPentagiUnreachableDegrades(t *testing.T) {
	ad := NewPentagiAdapter(&fakePentagi{reachable: false})
	if _, err := ad.Execute(pentagiAction()); !errors.Is(err, ErrEngineNotWired) {
		t.Fatalf("expected ErrEngineNotWired, got %v", err)
	}
}

func TestPentagiExtractsHypotheses(t *testing.T) {
	tasks := []map[string]any{
		{"id": "task_1", "title": "Auth testing", "status": "finished",
			"result": "Found IDOR on /api/users/{id}: changing id returns other users.", "subtasks": []any{}},
		{"id": "task_2", "title": "Empty", "status": "finished", "result": ""},
	}
	client := &fakePentagi{reachable: true, statuses: []string{"finished"}, tasks: tasks}
	ad := NewPentagiAdapter(client)
	ad.PollInterval = 0
	res, err := ad.Execute(pentagiAction())
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatal("result should be ok")
	}
	if client.created[0][0] != "anthropic" || !strings.Contains(client.created[0][1], "app.example.com") {
		t.Fatalf("flow should be created for admitted target via provider, got %v", client.created)
	}
	if len(res.Hypotheses) != 1 {
		t.Fatalf("expected 1 hypothesis (empty task skipped), got %d", len(res.Hypotheses))
	}
	h := res.Hypotheses[0]
	if !strings.Contains(h.Hypothesis, "IDOR") {
		t.Fatalf("hypothesis should carry the narrative: %q", h.Hypothesis)
	}
	if h.Status != models.StatusUnverified || h.IsReportable() {
		t.Fatal("hypothesis must be UNVERIFIED and not reportable")
	}
	if len(h.EvidenceIDs) == 0 {
		t.Fatal("hypothesis should cite its task-note evidence")
	}
	var hasCmd, hasNote bool
	for _, e := range res.Evidence {
		switch e.Kind {
		case models.EvidenceCommandOutput:
			hasCmd = true
		case models.EvidenceNote:
			hasNote = true
		}
	}
	if !hasCmd || !hasNote {
		t.Fatal("both the task-tree (command-output) and per-task (note) evidence should exist")
	}
}

func TestPentagiPollsUntilTerminal(t *testing.T) {
	tasks := []map[string]any{{"id": "t", "title": "x", "status": "finished", "result": "done"}}
	client := &fakePentagi{reachable: true, statuses: []string{"running", "running", "finished"}, tasks: tasks}
	ad := NewPentagiAdapter(client)
	ad.PollInterval = 0
	if _, err := ad.Execute(pentagiAction()); err != nil {
		t.Fatal(err)
	}
	if len(client.statuses) != 0 {
		t.Fatalf("should have drained running statuses, left %v", client.statuses)
	}
}
