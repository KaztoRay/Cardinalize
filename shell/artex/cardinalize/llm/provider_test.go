package llm

import (
	"testing"

	norma "github.com/Autumn-27/norma/llm"
)

func TestDefaultRoleSplit(t *testing.T) {
	m := DefaultRoleModelMap()
	if m.SpecFor(RolePlanner).Model == m.SpecFor(RoleParser).Model {
		t.Fatal("planner and parser should use different models (strong vs cheap)")
	}
	if m.SpecFor(RolePlanner).Format != norma.FormatAnthropic {
		t.Fatal("default format should be anthropic")
	}
	// unknown role falls back to planner
	if m.SpecFor(Role("bogus")).Model != m.SpecFor(RolePlanner).Model {
		t.Fatal("unknown role should fall back to the planner spec")
	}
}

func TestViaClaudeSubscription(t *testing.T) {
	m := ViaClaudeSubscription("http://127.0.0.1:8799/claude", "claude-opus-4-5")
	for _, r := range AllRoles {
		s := m.SpecFor(r)
		if s.BaseURL != "http://127.0.0.1:8799/claude" {
			t.Fatalf("role %s should route via the gateway, got %q", r, s.BaseURL)
		}
		if s.APIKey == "" {
			t.Fatalf("role %s should carry a placeholder key for the gateway", r)
		}
		if s.Format != norma.FormatAnthropic {
			t.Fatalf("role %s should use the anthropic format", r)
		}
	}
}

func TestCompleterForNonNil(t *testing.T) {
	p := NewProvider(nil)
	if p.CompleterFor(nil, RoleReporter) == nil {
		t.Fatal("CompleterFor should return a usable closure")
	}
}
