package core

import (
	"errors"
	"sync"
	"time"

	"github.com/Autumn-27/artex/cardinalize/engines"
	"github.com/Autumn-27/artex/cardinalize/llm"
	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/probe"
	"github.com/Autumn-27/artex/cardinalize/safety"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// DefaultConcurrency bounds how many actions/verifications run in parallel.
const DefaultConcurrency = 8

// DispatchResult is the outcome of dispatching one action.
type DispatchResult struct {
	Decision     safety.Decision
	EngineResult *engines.EngineResult
	Error        string
}

// Preflight is a readiness snapshot of an engagement.
type Preflight struct {
	ScopeName           string   `json:"scope_name"`
	AuthorizationActive bool     `json:"authorization_active"`
	AuthorizationReason string   `json:"authorization_reason"`
	AuditIntact         bool     `json:"audit_intact"`
	AvailableEngines    []string `json:"available_engines"`
	EnabledEngines      []string `json:"enabled_engines"`
	TargetCount         int      `json:"target_count"`
}

// Orchestrator wires safety + engines + verification into one enforced flow.
type Orchestrator struct {
	Config     *EngagementConfig
	scope      safety.ScopePolicy
	engagement safety.EngagementAuthorization
	audit      *safety.AuditLog
	guard      *safety.SafetyGuard
	store      *verification.EvidenceStore
	verifier   *verification.Verifier
	llm        *llm.Provider
	registry   *engines.Registry
	engines    []engines.EngineAdapter
	httpTool   *probe.HTTPTool
	// Concurrency bounds parallel dispatch/verification (0 → DefaultConcurrency).
	Concurrency int
}

// NewOrchestrator builds an orchestrator from a config and an optional approval backend.
func NewOrchestrator(config *EngagementConfig, approval safety.ApprovalBackend) (*Orchestrator, error) {
	scope, err := config.ResolvedScope()
	if err != nil {
		return nil, err
	}
	engagement, err := config.Authorization()
	if err != nil {
		return nil, err
	}
	audit, err := safety.NewAuditLog(config.AuditPath())
	if err != nil {
		return nil, err
	}
	store, err := verification.NewEvidenceStore(config.EvidencePath())
	if err != nil {
		return nil, err
	}
	reg := engines.NewRegistry()
	engines.RegisterBuiltinAdapters(reg)

	enabled := map[string]bool{}
	for _, e := range config.EnabledEngines {
		enabled[e] = true
	}
	var selected []engines.EngineAdapter
	for _, a := range reg.All() {
		if len(enabled) == 0 || enabled[a.Name()] {
			selected = append(selected, a)
		}
	}

	return &Orchestrator{
		Config:     config,
		scope:      scope,
		engagement: engagement,
		audit:      audit,
		guard:      safety.NewSafetyGuard(scope, engagement, safety.NewApprovalGate(approval), audit),
		store:      store,
		verifier:   verification.NewVerifier(store, nil),
		llm:        llm.NewProvider(&llm.RoleModelMap{Models: llm.DefaultRoleModelMap().Models}),
		registry:   reg,
		engines:    selected,
		httpTool:   probe.NewHTTPTool(0),
	}, nil
}

// Dispatch is the ONLY path from an intended action to an engine: it authorizes via the
// guard (scope + authz + approval + audit) first, and a denied action never reaches an
// adapter. Evidence the engine returns is added to the store.
func (o *Orchestrator) Dispatch(action *models.Action) DispatchResult {
	decision := o.guard.Authorize(action)
	if !decision.Allowed {
		return DispatchResult{Decision: decision}
	}
	adapter := o.registry.ForAction(action)
	if adapter == nil {
		return DispatchResult{Decision: decision, Error: "no engine adapter for action"}
	}
	result, err := adapter.Execute(action)
	if err != nil {
		if errors.Is(err, engines.ErrEngineNotWired) {
			return DispatchResult{Decision: decision, Error: "engine not wired: " + err.Error()}
		}
		return DispatchResult{Decision: decision, Error: err.Error()}
	}
	for _, ev := range result.Evidence {
		_, _ = o.store.Add(ev)
	}
	return DispatchResult{Decision: decision, EngineResult: &result}
}

// Verify routes a hypothesis through the verifier. It uses the named engine's own probe
// if it offers one, otherwise falls back to Cardinalize's built-in deterministic
// validators (probe.ForFinding) — so a web finding with an injectable target URL gets a
// real, reproducing exploit check and can reach CONFIRMED.
func (o *Orchestrator) Verify(finding models.Finding, engine string) (models.Finding, error) {
	var p verification.VerificationProbe
	if engine != "" {
		if a, ok := o.registry.Get(engine); ok {
			p = a.MakeProbe(finding)
		}
	}
	if p == nil {
		if built, ok := probe.ForFinding(finding, o.httpTool); ok {
			p = built
		}
	}
	return o.verifier.Verify(finding, p, nil)
}

// VerifyParallel verifies many findings concurrently (bounded by Concurrency), returning
// the graded findings in the same order. This is how Cardinalize validates a large batch
// of engine hypotheses at XBOW-like throughput without spending wall-clock serially.
func (o *Orchestrator) VerifyParallel(findings []models.Finding, engine string) []models.Finding {
	out := make([]models.Finding, len(findings))
	sem := make(chan struct{}, o.concurrency())
	var wg sync.WaitGroup
	for i := range findings {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			graded, err := o.Verify(findings[idx], engine)
			if err != nil {
				graded = findings[idx] // leave the hypothesis as-is on verifier error
			}
			out[idx] = graded
		}(i)
	}
	wg.Wait()
	return out
}

// DispatchParallel authorizes and runs independent actions concurrently (bounded by
// Concurrency). Each still passes the SafetyGuard first; results come back in order.
func (o *Orchestrator) DispatchParallel(actions []*models.Action) []DispatchResult {
	out := make([]DispatchResult, len(actions))
	sem := make(chan struct{}, o.concurrency())
	var wg sync.WaitGroup
	for i := range actions {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			out[idx] = o.Dispatch(actions[idx])
		}(i)
	}
	wg.Wait()
	return out
}

func (o *Orchestrator) concurrency() int {
	if o.Concurrency > 0 {
		return o.Concurrency
	}
	return DefaultConcurrency
}

// Preflight reports engagement readiness.
func (o *Orchestrator) Preflight() Preflight {
	active, reason := o.engagement.IsActive(time.Time{})
	intact, _ := o.audit.Verify()
	var avail, enabled []string
	for _, a := range o.engines {
		enabled = append(enabled, a.Name())
		if a.Available() {
			avail = append(avail, a.Name())
		}
	}
	return Preflight{
		ScopeName:           o.scope.Name,
		AuthorizationActive: active,
		AuthorizationReason: reason,
		AuditIntact:         intact,
		AvailableEngines:    avail,
		EnabledEngines:      enabled,
		TargetCount:         len(o.Config.Targets),
	}
}

// ScopeCheck reports how each configured target resolves against the scope guard.
func (o *Orchestrator) ScopeCheck() []ScopeResult {
	var out []ScopeResult
	for _, t := range o.Config.TargetObjects() {
		allowed, reason := o.scope.IsInScope(t)
		out = append(out, ScopeResult{Target: t.Value, Allowed: allowed, Reason: reason})
	}
	return out
}

// ScopeResult is one target's scope resolution.
type ScopeResult struct {
	Target  string `json:"target"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

// LLM exposes the role-routed provider (for callers that want to drive it).
func (o *Orchestrator) LLM() *llm.Provider { return o.llm }

// EvidenceStore exposes the engagement's evidence store.
func (o *Orchestrator) EvidenceStore() *verification.EvidenceStore { return o.store }
