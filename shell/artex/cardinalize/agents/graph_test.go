package agents

import (
	"testing"

	"github.com/Autumn-27/artex/cardinalize/models"
)

func TestBlackboard(t *testing.T) {
	b := NewBlackboard()
	b.PutFact("ports", []int{22, 80, 443})
	if v, ok := b.Fact("ports"); !ok || v == nil {
		t.Fatal("fact should be retrievable")
	}
	b.AddEvidence(*models.NewEvidence(models.EvidenceNote, "n"))
	b.AddHypothesis(*models.NewFinding("SQLi", "sqli", models.SeverityHigh, models.NewTarget("x")))
	facts, ev, hyp := b.Snapshot()
	if len(facts) != 1 || len(ev) != 1 || len(hyp) != 1 {
		t.Fatalf("snapshot off: %d facts, %d evidence, %d hypotheses", len(facts), len(ev), len(hyp))
	}
	// snapshot is a copy — mutating it must not affect the board
	facts["x"] = 1
	if _, ok := b.Fact("x"); ok {
		t.Fatal("snapshot should be a copy")
	}
}
