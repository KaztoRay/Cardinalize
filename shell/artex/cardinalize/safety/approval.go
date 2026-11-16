package safety

import (
	"fmt"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// ApprovalDecision is the outcome of a human-in-the-loop approval request.
type ApprovalDecision struct {
	Approved bool      `json:"approved"`
	Approver string    `json:"approver"`
	Reason   string    `json:"reason"`
	At       time.Time `json:"at"`
}

// ApprovalBackend decides how a human is asked to approve an action (CLI prompt,
// web UI, chat, ticket…).
type ApprovalBackend interface {
	Request(action *models.Action, context string) ApprovalDecision
}

// AutoDenyBackend is the fail-closed default: with no real approval channel wired,
// it denies. Never fail open.
type AutoDenyBackend struct{}

// Request always denies.
func (AutoDenyBackend) Request(action *models.Action, context string) ApprovalDecision {
	return ApprovalDecision{
		Approved: false,
		Approver: "auto-deny",
		Reason:   "no interactive approval backend configured; failing closed",
		At:       time.Now().UTC(),
	}
}

// CallbackBackend wraps any func(action, context) bool as an approval backend
// (useful for a CLI prompt, a test harness, or a web approval hook).
type CallbackBackend struct {
	Fn       func(action *models.Action, context string) bool
	Approver string
}

// Request calls the wrapped function.
func (c CallbackBackend) Request(action *models.Action, context string) ApprovalDecision {
	approver := c.Approver
	if approver == "" {
		approver = "callback"
	}
	ok := c.Fn(action, context)
	reason := "denied via callback"
	if ok {
		reason = "approved via callback"
	}
	return ApprovalDecision{Approved: ok, Approver: approver, Reason: reason, At: time.Now().UTC()}
}

// ApprovalGate approves automatically when the engagement pre-authorizes the risk
// tier, otherwise it asks the configured backend.
type ApprovalGate struct {
	Backend ApprovalBackend
}

// NewApprovalGate returns a gate using the given backend, or AutoDenyBackend if nil.
func NewApprovalGate(backend ApprovalBackend) *ApprovalGate {
	if backend == nil {
		backend = AutoDenyBackend{}
	}
	return &ApprovalGate{Backend: backend}
}

// Evaluate approves automatically when pre-authorized, otherwise asks the human.
func (g *ApprovalGate) Evaluate(action *models.Action, engagement EngagementAuthorization) ApprovalDecision {
	if engagement.Preauthorizes(action.Risk) {
		return ApprovalDecision{
			Approved: true,
			Approver: "engagement-preauthorization",
			Reason:   fmt.Sprintf("risk '%s' pre-authorized by engagement %s", action.Risk, engagement.EngagementID),
			At:       time.Now().UTC(),
		}
	}
	context := fmt.Sprintf("engagement=%s client=%s risk=%s kind=%s target=%s",
		engagement.EngagementID, engagement.Client, action.Risk, action.Kind, action.Target.Value)
	return g.Backend.Request(action, context)
}
