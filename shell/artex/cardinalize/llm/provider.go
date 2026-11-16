// Package llm gives Cardinalize unified, per-role LLM access, routed through ARTEX's
// norma/llm provider (so there is ONE LLM stack for the whole binary).
//
// Anti-hallucination design choices live here too: different roles map to different
// models (strong reasoning for PLANNER and DISCONFIRMER, cheap/local for PARSER —
// PentestGPT-style role split), and the verifier never calls this to DECIDE a finding
// — the LLM only proposes.
//
// Go port of the Python cardinalize.llm.provider (LiteLLM -> norma).
package llm

import (
	"context"
	"fmt"

	norma "github.com/Autumn-27/norma/llm"
)

// Role selects which model a completion runs on.
type Role string

const (
	RolePlanner      Role = "planner"      // proposes actions / attack paths (strong model)
	RoleHypothesizer Role = "hypothesizer" // proposes vuln hypotheses from observations
	RoleDisconfirmer Role = "disconfirmer" // adversarially tries to refute (strong model)
	RoleParser       Role = "parser"       // summarizes/parses tool output (cheap/local ok)
	RoleReporter     Role = "reporter"     // drafts human-readable report text
)

// AllRoles lists every role, for iteration.
var AllRoles = []Role{RolePlanner, RoleHypothesizer, RoleDisconfirmer, RoleParser, RoleReporter}

// ModelSpec is one role's routing: a norma wire format, a model slug, and optional
// BaseURL/APIKey (set both when routing through the Cardinalize subscription gateway).
type ModelSpec struct {
	Format  norma.Format `json:"format"`
	Model   string       `json:"model"`
	BaseURL string       `json:"base_url"`
	APIKey  string       `json:"api_key"`
}

// ModelRoles pins a model to each Cardinalize task-model role the operator configures
// in settings: Detection proposes vulnerabilities, Verification adversarially confirms
// or refutes them. The defaults match the recommended split — Codex (OpenAI) for
// detection, Claude (Anthropic) for verification — both via the subscription gateway.
type ModelRoles struct {
	Detection    ModelSpec `json:"detection"`
	Verification ModelSpec `json:"verification"`
}

// DefaultModelRoles returns the recommended detection=Codex / verification=Claude split
// routed through the local subscription gateway (gatewayBase e.g. http://127.0.0.1:8799).
func DefaultModelRoles(gatewayBase string) ModelRoles {
	if gatewayBase == "" {
		gatewayBase = "http://127.0.0.1:8799"
	}
	return ModelRoles{
		Detection:    ModelSpec{Format: norma.FormatOpenAIResponses, Model: "gpt-5.4-codex", BaseURL: gatewayBase + "/chatgpt", APIKey: "cardinalize-gateway-oauth"},
		Verification: ModelSpec{Format: norma.FormatAnthropic, Model: "claude-opus-4-5", BaseURL: gatewayBase + "/claude", APIKey: "cardinalize-gateway-oauth"},
	}
}

// Valid reports whether a spec has a format + model (the minimum to run).
func (s ModelSpec) Valid() bool { return s.Format != "" && s.Model != "" }

// CompleteSpec runs one single-turn completion on an explicit ModelSpec (no role map),
// used by the code-review and other model-role features.
func CompleteSpec(ctx context.Context, spec ModelSpec, system, user string, temperature float64, maxTokens int) (string, error) {
	provider, err := norma.NewProvider(norma.Config{Format: spec.Format, BaseURL: spec.BaseURL, APIKey: spec.APIKey, Model: spec.Model})
	if err != nil {
		return "", fmt.Errorf("llm: build provider: %w", err)
	}
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	temp := temperature
	msg, _, _, err := provider.Complete(ctx, norma.CompletionRequest{
		System:      []string{system},
		Messages:    []norma.Message{norma.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &temp,
	})
	if err != nil {
		return "", err
	}
	return msg.Text(), nil
}

// RoleModelMap maps each role to a ModelSpec. Defaults route to Anthropic Claude via
// norma's native Anthropic format; override per deployment (e.g. via the gateway).
type RoleModelMap struct {
	Models map[Role]ModelSpec
}

// DefaultRoleModelMap returns the standard role split (strong/cheap by role).
func DefaultRoleModelMap() RoleModelMap {
	return RoleModelMap{Models: map[Role]ModelSpec{
		RolePlanner:      {Format: norma.FormatAnthropic, Model: "claude-opus-4-5"},
		RoleHypothesizer: {Format: norma.FormatAnthropic, Model: "claude-sonnet-4-5"},
		RoleDisconfirmer: {Format: norma.FormatAnthropic, Model: "claude-opus-4-5"},
		RoleParser:       {Format: norma.FormatAnthropic, Model: "claude-haiku-4-5"},
		RoleReporter:     {Format: norma.FormatAnthropic, Model: "claude-sonnet-4-5"},
	}}
}

// ViaClaudeSubscription routes every role through the Cardinalize gateway's Claude
// (Anthropic) mount — a claude.ai subscription instead of a metered API key. The
// gateway strips the placeholder key and injects the OAuth bearer.
func ViaClaudeSubscription(gatewayClaudeBaseURL, model string) RoleModelMap {
	if model == "" {
		model = "claude-opus-4-5"
	}
	m := map[Role]ModelSpec{}
	for _, r := range AllRoles {
		m[r] = ModelSpec{
			Format:  norma.FormatAnthropic,
			Model:   model,
			BaseURL: gatewayClaudeBaseURL,
			APIKey:  "cardinalize-gateway-oauth",
		}
	}
	return RoleModelMap{Models: m}
}

// SpecFor returns the ModelSpec for a role, falling back to the planner's.
func (m RoleModelMap) SpecFor(role Role) ModelSpec {
	if s, ok := m.Models[role]; ok {
		return s
	}
	return m.Models[RolePlanner]
}

// Provider routes completions to the right model per role via norma.
type Provider struct {
	RoleMap RoleModelMap
}

// NewProvider returns a provider using the given role map (zero value → defaults).
func NewProvider(roleMap *RoleModelMap) *Provider {
	rm := DefaultRoleModelMap()
	if roleMap != nil && roleMap.Models != nil {
		rm = *roleMap
	}
	return &Provider{RoleMap: rm}
}

// Complete routes a single-turn completion to the role's model and returns the text.
func (p *Provider) Complete(ctx context.Context, role Role, system, user string, temperature float64, maxTokens int) (string, error) {
	spec := p.RoleMap.SpecFor(role)
	provider, err := norma.NewProvider(norma.Config{
		Format:  spec.Format,
		BaseURL: spec.BaseURL,
		APIKey:  spec.APIKey,
		Model:   spec.Model,
	})
	if err != nil {
		return "", fmt.Errorf("llm: build provider for role %s: %w", role, err)
	}
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	temp := temperature
	req := norma.CompletionRequest{
		System:      []string{system},
		Messages:    []norma.Message{norma.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &temp,
	}
	msg, _, _, err := provider.Complete(ctx, req)
	if err != nil {
		return "", err
	}
	return msg.Text(), nil
}

// CompleterFor returns a closure that completes under a fixed role at low temperature,
// suitable for the consulting advisory assistant's injected Completer.
func (p *Provider) CompleterFor(ctx context.Context, role Role) func(system, user string) (string, error) {
	return func(system, user string) (string, error) {
		return p.Complete(ctx, role, system, user, 0.1, 4096)
	}
}
