package safety

import (
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// EngagementAuthorization records the explicit written authorization that
// legitimizes an engagement. It does not create authorization — a human does that
// off-system (signed SoW, bug-bounty enrollment) — it records and enforces it: who
// authorized what, for which scope, during which window, with a reference to the
// signed artifact.
type EngagementAuthorization struct {
	EngagementID     string             `json:"engagement_id"`
	Client           string             `json:"client"`
	AuthorizedBy     string             `json:"authorized_by"`
	AuthorizationRef string             `json:"authorization_ref"` // signed artifact pointer
	ScopeName        string             `json:"scope_name"`
	ValidFrom        time.Time          `json:"valid_from"`
	ValidUntil       time.Time          `json:"valid_until"`
	PreauthorizedRisk []models.RiskTier `json:"preauthorized_risk"`
	Contact          string             `json:"contact,omitempty"`
	Notes            string             `json:"notes,omitempty"`
}

// IsActive reports whether the engagement is signed and within its window at `at`
// (nil/zero = now).
func (e EngagementAuthorization) IsActive(at time.Time) (bool, string) {
	now := at
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Before(e.ValidFrom) {
		return false, fmt.Sprintf("engagement authorization not yet valid (starts %s)", e.ValidFrom.Format(time.RFC3339))
	}
	if now.After(e.ValidUntil) {
		return false, fmt.Sprintf("engagement authorization expired (%s)", e.ValidUntil.Format(time.RFC3339))
	}
	if strings.TrimSpace(e.AuthorizationRef) == "" {
		return false, "engagement has no authorization reference (unsigned)"
	}
	return true, "engagement authorization active"
}

// Preauthorizes reports whether the given risk tier runs without per-action human
// approval (i.e. it is at or below some pre-authorized tier).
func (e EngagementAuthorization) Preauthorizes(risk models.RiskTier) bool {
	tiers := e.PreauthorizedRisk
	if len(tiers) == 0 {
		tiers = []models.RiskTier{models.RiskPassive}
	}
	for _, t := range tiers {
		if risk.Level() <= t.Level() {
			return true
		}
	}
	return false
}
