// Package agents provides a minimal shared blackboard + agent-node contract.
// Specialized agents (recon, exploit, post-exploit, verifier) read/write a shared
// Blackboard so discoveries chain across agents. Each agent proposes Actions; the
// orchestrator — not the agent — authorizes and dispatches them.
//
// Go port of the Python cardinalize.agents.graph.
package agents

import (
	"sync"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// Blackboard is thread-safe shared state for parallel agents.
type Blackboard struct {
	mu         sync.RWMutex
	facts      map[string]any
	evidence   []models.Evidence
	hypotheses []models.Finding
}

// NewBlackboard returns an empty blackboard.
func NewBlackboard() *Blackboard {
	return &Blackboard{facts: map[string]any{}}
}

// PutFact records a named fact.
func (b *Blackboard) PutFact(key string, value any) {
	b.mu.Lock()
	b.facts[key] = value
	b.mu.Unlock()
}

// Fact reads a named fact.
func (b *Blackboard) Fact(key string) (any, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	v, ok := b.facts[key]
	return v, ok
}

// AddEvidence appends an evidence artifact.
func (b *Blackboard) AddEvidence(ev models.Evidence) {
	b.mu.Lock()
	b.evidence = append(b.evidence, ev)
	b.mu.Unlock()
}

// AddHypothesis appends a hypothesis finding.
func (b *Blackboard) AddHypothesis(f models.Finding) {
	b.mu.Lock()
	b.hypotheses = append(b.hypotheses, f)
	b.mu.Unlock()
}

// Snapshot returns a copy of the current board state.
func (b *Blackboard) Snapshot() (facts map[string]any, evidence []models.Evidence, hypotheses []models.Finding) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	facts = make(map[string]any, len(b.facts))
	for k, v := range b.facts {
		facts[k] = v
	}
	evidence = append([]models.Evidence{}, b.evidence...)
	hypotheses = append([]models.Finding{}, b.hypotheses...)
	return facts, evidence, hypotheses
}

// AgentNode proposes actions from the current blackboard state. It never executes
// against a target itself — it returns Actions for the orchestrator to gate and dispatch.
type AgentNode interface {
	Role() string
	Propose(board *Blackboard) []*models.Action
}
