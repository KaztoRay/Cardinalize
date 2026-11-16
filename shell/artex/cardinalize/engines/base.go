// Package engines holds the engine-adapter contract and the adapters that wrap each
// upstream engine (strix, pentagi, ARTEX, PentestGPT, CyberStrike). Each engine stays
// in its native runtime; an adapter wraps it behind a uniform contract. Adapters
// NEVER touch a target on their own — the orchestrator authorizes every Action through
// the safety guard first, then hands the approved action to the adapter. Everything an
// adapter imports is UNVERIFIED until Cardinalize's verifier grades it.
//
// Go port of the Python cardinalize.engines.
package engines

import (
	"errors"
	"sync"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// ErrEngineNotWired is returned when an adapter's upstream integration is not
// connected in the current deployment.
var ErrEngineNotWired = errors.New("engine integration not wired")

// EngineCapability declares a phase an engine can work in and the action kinds it
// handles there (empty kinds = any kind in that phase).
type EngineCapability struct {
	Phase       models.Phase `json:"phase"`
	ActionKinds []string     `json:"action_kinds"`
}

// EngineResult is what an adapter returns from Execute. Hypotheses are LLM-proposed
// and are NOT findings until the verifier confirms them.
type EngineResult struct {
	OK         bool              `json:"ok"`
	ActionID   string            `json:"action_id"`
	Evidence   []models.Evidence `json:"evidence"`
	Hypotheses []models.Finding  `json:"hypotheses"`
	Detail     string            `json:"detail"`
}

// EngineAdapter is the contract every engine wrapper fulfills. Execute receives only
// actions the SafetyGuard has already approved.
type EngineAdapter interface {
	Name() string
	SourceLicense() string
	SourceURL() string
	Available() bool
	Capabilities() []EngineCapability
	// Execute runs ONE already-authorized action. A non-nil error means the engine
	// is not wired/reachable (the analogue of the Python EngineNotWired); a run that
	// completed but found nothing returns a result with OK set and no error.
	Execute(action *models.Action) (EngineResult, error)
	// MakeProbe returns a deterministic probe that re-tests the finding, or nil if
	// this engine cannot.
	MakeProbe(finding models.Finding) verification.VerificationProbe
}

// Supports reports whether the adapter can perform the given phase+kind.
func Supports(a EngineAdapter, phase models.Phase, kind string) bool {
	for _, cap := range a.Capabilities() {
		if cap.Phase == phase && (len(cap.ActionKinds) == 0 || contains(cap.ActionKinds, kind)) {
			return true
		}
	}
	return false
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// Registry holds adapters by name.
type Registry struct {
	mu       sync.RWMutex
	adapters map[string]EngineAdapter
	order    []string
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{adapters: map[string]EngineAdapter{}}
}

// Register adds (or replaces) an adapter by its name.
func (r *Registry) Register(a EngineAdapter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.adapters[a.Name()]; !ok {
		r.order = append(r.order, a.Name())
	}
	r.adapters[a.Name()] = a
}

// Get returns the adapter registered under name, or (nil, false).
func (r *Registry) Get(name string) (EngineAdapter, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.adapters[name]
	return a, ok
}

// All returns every registered adapter in registration order.
func (r *Registry) All() []EngineAdapter {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]EngineAdapter, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.adapters[n])
	}
	return out
}

// Available returns every adapter whose engine is currently reachable.
func (r *Registry) Available() []EngineAdapter {
	out := []EngineAdapter{}
	for _, a := range r.All() {
		if a.Available() {
			out = append(out, a)
		}
	}
	return out
}

// ForAction picks the adapter for an action: an explicit engine wins, otherwise the
// first available adapter that supports the action's phase+kind.
func (r *Registry) ForAction(action *models.Action) EngineAdapter {
	if action.Engine != "" {
		if a, ok := r.Get(action.Engine); ok {
			return a
		}
	}
	for _, a := range r.All() {
		if a.Available() && Supports(a, action.Phase, action.Kind) {
			return a
		}
	}
	return nil
}

// DefaultRegistry is the process-wide adapter registry.
var DefaultRegistry = NewRegistry()
