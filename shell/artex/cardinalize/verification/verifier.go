package verification

import (
	"fmt"
	"math"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// GateResult is the outcome of one baseline→attack→differential run.
type GateResult struct {
	Triggered bool           `json:"triggered"` // did the attack produce a materially different result?
	Strength  float64        `json:"strength"`  // 0..1 how strong/clean the differential is
	Detail    string         `json:"detail"`
	Baseline  map[string]any `json:"baseline"`
	Attack    map[string]any `json:"attack"`
}

// VerificationProbe is supplied by an engine adapter. It deterministically tests one
// candidate by actually interacting with the target (within the safety guard) and
// comparing a benign baseline to the attack. No LLM judgment here — the differential
// is the signal.
type VerificationProbe interface {
	RunGate() GateResult
}

// Disconfirmer is the adversarial step: it actively tries to show the candidate is a
// false positive, returning (refuted, reason). It may be LLM-driven to GENERATE
// counter-tests, but the refutation must be grounded in a concrete counter-observation.
type Disconfirmer interface {
	TryRefute(finding models.Finding, gates []GateResult) (bool, string)
}

// VerifyConfig tunes the reproducibility thresholds.
type VerifyConfig struct {
	Reproductions   int     // independent attack runs required
	MinSuccessRatio float64 // fraction that must trigger to CONFIRM (default: all)
	MinStrength     float64 // minimum differential strength to count a trigger
	PlausibleRatio  float64 // below confirm but above this ⇒ PLAUSIBLE
}

// DefaultVerifyConfig returns the standard thresholds (3 reps, all-must-trigger).
func DefaultVerifyConfig() VerifyConfig {
	return VerifyConfig{Reproductions: 3, MinSuccessRatio: 1.0, MinStrength: 0.5, PlausibleRatio: 0.34}
}

// Verifier turns a hypothesis into a graded, evidence-backed finding.
type Verifier struct {
	Store  *EvidenceStore
	Config VerifyConfig
}

// NewVerifier returns a verifier over the store (zero config → defaults).
func NewVerifier(store *EvidenceStore, config *VerifyConfig) *Verifier {
	cfg := DefaultVerifyConfig()
	if config != nil {
		cfg = *config
	}
	return &Verifier{Store: store, Config: cfg}
}

// Verify grades a candidate finding. probe/disconfirmer may be nil. The returned
// Finding is a graded copy; the input is never mutated. The LLM never reaches the
// grading decision — it is deterministic.
func (v *Verifier) Verify(finding models.Finding, probe VerificationProbe, disconfirmer Disconfirmer) (models.Finding, error) {
	cfg := v.Config
	out := finding // value copy

	// 1. citation integrity. A finding citing missing evidence is a hallucination.
	if len(finding.EvidenceIDs) > 0 {
		ok, missing := v.Store.ValidateCitations(finding)
		if !ok {
			out.Status = models.StatusRefuted
			out.Confidence = 0.0
			out.Refutation = fmt.Sprintf("cites non-existent evidence %v (hallucinated citation)", missing)
			return out, nil
		}
	}

	// Without a probe we cannot prove anything: stay at best PLAUSIBLE, never CONFIRMED.
	if probe == nil {
		if len(finding.EvidenceIDs) > 0 {
			out.Status = models.StatusPlausible
		} else {
			out.Status = models.StatusUnverified
		}
		out.Confidence = 0.0
		return out, nil
	}

	// 2. reproducibility loop
	gates := make([]GateResult, 0, cfg.Reproductions)
	triggers := 0
	newEvidence := make([]string, 0, cfg.Reproductions)
	for i := 0; i < cfg.Reproductions; i++ {
		gate := probe.RunGate()
		gates = append(gates, gate)
		counted := gate.Triggered && gate.Strength >= cfg.MinStrength
		if counted {
			triggers++
		}
		state := "no-trigger"
		if counted {
			state = "TRIGGERED"
		}
		ev := models.NewEvidence(models.EvidenceDiff,
			fmt.Sprintf("verification gate %d/%d: %s (strength=%.2f)", i+1, cfg.Reproductions, state, gate.Strength))
		ev.Data = map[string]any{"baseline": gate.Baseline, "attack": gate.Attack, "detail": gate.Detail}
		id, err := v.Store.Add(*ev)
		if err != nil {
			return out, err
		}
		newEvidence = append(newEvidence, id)
	}

	ratio := 0.0
	if cfg.Reproductions > 0 {
		ratio = float64(triggers) / float64(cfg.Reproductions)
	}
	meanStrength := 0.0
	if len(gates) > 0 {
		var sum float64
		for _, g := range gates {
			sum += g.Strength
		}
		meanStrength = sum / float64(len(gates))
	}

	// 3. adversarial disconfirmation
	refuted, refuteReason := false, ""
	if disconfirmer != nil {
		refuted, refuteReason = disconfirmer.TryRefute(finding, gates)
	}

	// 4. deterministic grading — the LLM never reaches this decision
	allEvidence := append(append([]string{}, finding.EvidenceIDs...), newEvidence...)
	out.EvidenceIDs = allEvidence
	out.Reproductions = triggers

	if refuted {
		out.Status = models.StatusRefuted
		out.Confidence = 0.0
		out.Refutation = refuteReason
		return out, nil
	}

	switch {
	case ratio >= cfg.MinSuccessRatio && meanStrength >= cfg.MinStrength:
		out.Status = models.StatusConfirmed
		out.Confidence = round3(math.Min(1.0, 0.5+0.5*meanStrength) * ratio)
		out.Refutation = ""
	case ratio >= cfg.PlausibleRatio:
		out.Status = models.StatusPlausible
		out.Confidence = round3(0.4 * ratio * math.Max(meanStrength, 0.1))
		out.Refutation = ""
	default:
		out.Status = models.StatusRefuted
		out.Confidence = 0.0
		out.Refutation = fmt.Sprintf("attack did not reproduce reliably (ratio=%.2f, strength=%.2f)", ratio, meanStrength)
	}
	return out, nil
}

func round3(x float64) float64 { return math.Round(x*1000) / 1000 }
