package safety

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// Decision is the outcome of SafetyGuard.Authorize.
type Decision struct {
	Allowed  bool   `json:"allowed"`
	Stage    string `json:"stage"` // prohibition | scope | authorization | approval
	Reason   string `json:"reason"`
	ActionID string `json:"action_id"`
	Approver string `json:"approver,omitempty"`
}

// Err returns a non-nil error when the action was denied, for callers that prefer
// fail-fast control flow (the analogue of the Python raise_if_denied).
func (d Decision) Err() error {
	if d.Allowed {
		return nil
	}
	return fmt.Errorf("[%s] action %s denied: %s", d.Stage, d.ActionID, d.Reason)
}

// SafetyGuard is the single choke point every offensive action must pass through.
// Checks run fail-closed in order: program prohibitions, scope, engagement
// authorization window, then human approval. Every outcome is written to the audit
// log.
type SafetyGuard struct {
	Scope      ScopePolicy
	Engagement EngagementAuthorization
	Approval   *ApprovalGate
	Audit      *AuditLog
}

// NewSafetyGuard wires the four safety components together.
func NewSafetyGuard(scope ScopePolicy, engagement EngagementAuthorization,
	approval *ApprovalGate, audit *AuditLog) *SafetyGuard {
	if approval == nil {
		approval = NewApprovalGate(nil)
	}
	return &SafetyGuard{Scope: scope, Engagement: engagement, Approval: approval, Audit: audit}
}

// Authorize evaluates an action and records the decision to the audit log.
func (g *SafetyGuard) Authorize(action *models.Action) Decision {
	decision := g.evaluate(action)
	if g.Audit != nil {
		_, _ = g.Audit.Record("action.decision", map[string]any{
			"action":   actionToMap(action),
			"allowed":  decision.Allowed,
			"stage":    decision.Stage,
			"reason":   decision.Reason,
			"approver": decision.Approver,
		})
	}
	return decision
}

func (g *SafetyGuard) evaluate(action *models.Action) Decision {
	// 1. program-level prohibitions (bug-bounty / engagement bans)
	if ok, reason := g.Scope.ActionAllowed(action.Kind, string(action.Risk)); !ok {
		return Decision{Allowed: false, Stage: "prohibition", Reason: reason, ActionID: action.ID}
	}
	// 2. scope
	if ok, reason := g.Scope.IsInScope(action.Target); !ok {
		return Decision{Allowed: false, Stage: "scope", Reason: reason, ActionID: action.ID}
	}
	// 3. engagement authorization window
	if ok, reason := g.Engagement.IsActive(time.Time{}); !ok {
		return Decision{Allowed: false, Stage: "authorization", Reason: reason, ActionID: action.ID}
	}
	// 4. human-in-the-loop approval
	approval := g.Approval.Evaluate(action, g.Engagement)
	if !approval.Approved {
		return Decision{Allowed: false, Stage: "approval", Reason: approval.Reason,
			ActionID: action.ID, Approver: approval.Approver}
	}
	return Decision{Allowed: true, Stage: "approval", Reason: approval.Reason,
		ActionID: action.ID, Approver: approval.Approver}
}

func actionToMap(action *models.Action) map[string]any {
	b, err := json.Marshal(action)
	if err != nil {
		return map[string]any{"id": action.ID}
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return map[string]any{"id": action.ID}
	}
	return m
}
