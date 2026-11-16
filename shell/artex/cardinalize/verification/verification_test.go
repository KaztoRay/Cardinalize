package verification

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cardinalize/models"
)

type alwaysProbe struct {
	triggered bool
	strength  float64
}

func (p alwaysProbe) RunGate() GateResult {
	return GateResult{Triggered: p.triggered, Strength: p.strength, Detail: "test",
		Baseline: map[string]any{"x": 0}, Attack: map[string]any{"x": 1}}
}

// flakyProbe triggers on alternating calls → T,F,T over 3 runs (2/3).
type flakyProbe struct{ n int }

func (p *flakyProbe) RunGate() GateResult {
	p.n++
	trig := p.n%2 == 1
	s := 0.0
	if trig {
		s = 0.9
	}
	return GateResult{Triggered: trig, Strength: s}
}

type refuteDisconfirmer struct{ reason string }

func (d refuteDisconfirmer) TryRefute(models.Finding, []GateResult) (bool, string) {
	return true, d.reason
}

func finding(evidenceIDs ...string) models.Finding {
	f := models.NewFinding("SQLi in id param", "sqli", models.SeverityInfo, models.NewTarget("app.example.com"))
	if evidenceIDs != nil {
		f.EvidenceIDs = evidenceIDs
	}
	return *f
}

func newStore(t *testing.T) *EvidenceStore {
	t.Helper()
	s, err := NewEvidenceStore("")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestHallucinatedCitationRefuted(t *testing.T) {
	v := NewVerifier(newStore(t), nil)
	f, err := v.Verify(finding("ev_does_not_exist"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != models.StatusRefuted {
		t.Fatalf("status = %q, want refuted", f.Status)
	}
	if f.Refutation == "" || !strings.Contains(f.Refutation, "hallucinated") {
		t.Fatalf("refutation should mention hallucination: %q", f.Refutation)
	}
}

func TestNoProbeStaysUnverified(t *testing.T) {
	v := NewVerifier(newStore(t), nil)
	f, _ := v.Verify(finding(), nil, nil)
	if f.Status != models.StatusUnverified {
		t.Fatalf("status = %q, want unverified", f.Status)
	}
}

func TestReproducibleAttackConfirmed(t *testing.T) {
	v := NewVerifier(newStore(t), nil)
	f, _ := v.Verify(finding(), alwaysProbe{true, 0.9}, nil)
	if f.Status != models.StatusConfirmed {
		t.Fatalf("status = %q, want confirmed", f.Status)
	}
	if f.Reproductions != 3 {
		t.Fatalf("reproductions = %d, want 3", f.Reproductions)
	}
	if f.Confidence <= 0.5 {
		t.Fatalf("confidence = %f, want > 0.5", f.Confidence)
	}
	if !f.IsReportable() {
		t.Fatal("confirmed finding should be reportable")
	}
	if v.Store.Len() != 3 {
		t.Fatalf("expected 3 gate-evidence artifacts, got %d", v.Store.Len())
	}
}

func TestNeverTriggersRefuted(t *testing.T) {
	v := NewVerifier(newStore(t), nil)
	f, _ := v.Verify(finding(), alwaysProbe{false, 0.0}, nil)
	if f.Status != models.StatusRefuted {
		t.Fatalf("status = %q, want refuted", f.Status)
	}
	if f.IsReportable() {
		t.Fatal("refuted finding must not be reportable")
	}
}

func TestFlakyAttackIsPlausible(t *testing.T) {
	v := NewVerifier(newStore(t), nil)
	f, _ := v.Verify(finding(), &flakyProbe{}, nil)
	if f.Status != models.StatusPlausible {
		t.Fatalf("status = %q, want plausible", f.Status)
	}
	if f.IsReportable() {
		t.Fatal("plausible finding must not be reportable")
	}
}

func TestDisconfirmerRefutes(t *testing.T) {
	v := NewVerifier(newStore(t), nil)
	f, _ := v.Verify(finding(), alwaysProbe{true, 0.9}, refuteDisconfirmer{"counter-observation: WAF blocked"})
	if f.Status != models.StatusRefuted {
		t.Fatalf("status = %q, want refuted by disconfirmer", f.Status)
	}
	if f.Refutation != "counter-observation: WAF blocked" {
		t.Fatalf("refutation = %q", f.Refutation)
	}
}

func TestEvidenceSealedWithHash(t *testing.T) {
	s := newStore(t)
	id, err := s.Add(*models.NewEvidence(models.EvidenceNote, "x"))
	if err != nil {
		t.Fatal(err)
	}
	e, ok := s.Get(id)
	if !ok || e.SHA256 == "" {
		t.Fatal("stored evidence should be sealed with a hash")
	}
}

func TestInputFindingNotMutated(t *testing.T) {
	v := NewVerifier(newStore(t), nil)
	in := finding()
	_, _ = v.Verify(in, alwaysProbe{true, 0.9}, nil)
	if in.Status != models.StatusUnverified || len(in.EvidenceIDs) != 0 {
		t.Fatal("Verify must not mutate its input finding")
	}
}
