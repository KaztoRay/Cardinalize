package engines

import (
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cardinalize/models"
)

type fakeCyberStrike struct {
	provider bool
	messages []map[string]any
	prompted [][5]string
}

func (f *fakeCyberStrike) IsHealthy() bool   { return true }
func (f *fakeCyberStrike) Start() error      { return nil }
func (f *fakeCyberStrike) HasProvider() bool { return f.provider }
func (f *fakeCyberStrike) CreateSession() (string, error) {
	return "ses_test123", nil
}
func (f *fakeCyberStrike) Prompt(sessionID, text, providerID, modelID, agent string) (map[string]any, error) {
	f.prompted = append(f.prompted, [5]string{sessionID, text, providerID, modelID, agent})
	return map[string]any{"info": map[string]any{"id": "msg_1"}, "parts": []any{}}, nil
}
func (f *fakeCyberStrike) Messages(string) ([]map[string]any, error) { return f.messages, nil }

func csAction() *models.Action {
	a := models.NewAction("cyberstrike", "scan", models.RiskIntrusive, models.NewTarget("app.example.com"))
	a.Phase = models.PhaseVulnHypothesis
	return a
}

func TestCyberStrikeNoProviderDegrades(t *testing.T) {
	ad := NewCyberStrikeAdapter(&fakeCyberStrike{provider: false}, "anthropic", "claude-x")
	if _, err := ad.Execute(csAction()); !errors.Is(err, ErrEngineNotWired) {
		t.Fatalf("expected ErrEngineNotWired, got %v", err)
	}
}

func TestCyberStrikeMissingModelDegrades(t *testing.T) {
	ad := NewCyberStrikeAdapter(&fakeCyberStrike{provider: true}, "", "")
	if _, err := ad.Execute(csAction()); !errors.Is(err, ErrEngineNotWired) {
		t.Fatalf("expected ErrEngineNotWired, got %v", err)
	}
}

func TestCyberStrikeExtractsHypotheses(t *testing.T) {
	messages := []map[string]any{{
		"parts": []any{map[string]any{
			"tool": "vulnerability_add",
			"state": map[string]any{"output": map[string]any{
				"title": "Reflected XSS in q param", "class": "xss", "severity": "high",
				"cwe": "CWE-79", "description": "q parameter reflected unencoded",
			}},
		}},
	}}
	srv := &fakeCyberStrike{provider: true, messages: messages}
	ad := NewCyberStrikeAdapter(srv, "anthropic", "claude-opus-5-5")
	res, err := ad.Execute(csAction())
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatal("result should be ok")
	}
	if srv.prompted[0][0] != "ses_test123" || !strings.Contains(srv.prompted[0][1], "app.example.com") {
		t.Fatalf("admitted target should be used, got %v", srv.prompted)
	}
	if len(res.Hypotheses) != 1 {
		t.Fatalf("expected 1 hypothesis, got %d", len(res.Hypotheses))
	}
	h := res.Hypotheses[0]
	if h.VulnClass != "xss" || h.CWE != "CWE-79" {
		t.Fatalf("unexpected hypothesis %+v", h)
	}
	if h.Status != models.StatusUnverified || h.IsReportable() {
		t.Fatal("must be UNVERIFIED and not reportable")
	}
	if len(res.Evidence) != 1 {
		t.Fatalf("expected 1 evidence, got %d", len(res.Evidence))
	}
}

func TestCyberStrikeNonVulnPartsIgnored(t *testing.T) {
	messages := []map[string]any{{
		"parts": []any{map[string]any{"tool": "bash", "state": map[string]any{"output": map[string]any{"stdout": "ls"}}}},
	}}
	ad := NewCyberStrikeAdapter(&fakeCyberStrike{provider: true, messages: messages}, "p", "m")
	res, err := ad.Execute(csAction())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hypotheses) != 0 {
		t.Fatalf("non-vuln parts must be ignored, got %d", len(res.Hypotheses))
	}
}
