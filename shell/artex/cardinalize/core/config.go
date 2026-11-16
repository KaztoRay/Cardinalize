// Package core wires the Cardinalize layers into one enforced flow: an EngagementConfig
// authorizes and bounds a run (who authorized what scope, for how long), and the
// Orchestrator guarantees the only path from an intended Action to an engine runs
// through the SafetyGuard first, with every hypothesis routed through the Verifier.
//
// Go port of the Python cardinalize.core.
package core

import (
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Autumn-27/artex/cardinalize/bugbounty"
	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/safety"
)

// EngagementBlock is the authorization header of an engagement.
type EngagementBlock struct {
	EngagementID      string    `yaml:"engagement_id" json:"engagement_id"`
	Client            string    `yaml:"client" json:"client"`
	AuthorizedBy      string    `yaml:"authorized_by" json:"authorized_by"`
	AuthorizationRef  string    `yaml:"authorization_ref" json:"authorization_ref"`
	ValidFrom         time.Time `yaml:"valid_from" json:"valid_from"`
	ValidUntil        time.Time `yaml:"valid_until" json:"valid_until"`
	PreauthorizedRisk []string  `yaml:"preauthorized_risk" json:"preauthorized_risk"`
	Contact           string    `yaml:"contact" json:"contact,omitempty"`
}

// ScopeBlock is a directly-specified scope policy.
type ScopeBlock struct {
	Name                  string   `yaml:"name" json:"name"`
	Allow                 []string `yaml:"allow" json:"allow"`
	Deny                  []string `yaml:"deny" json:"deny"`
	ProhibitedActionKinds []string `yaml:"prohibited_action_kinds" json:"prohibited_action_kinds"`
	ProhibitedRisk        []string `yaml:"prohibited_risk" json:"prohibited_risk"`
}

// EngagementConfig is the single file that authorizes and bounds a run.
type EngagementConfig struct {
	Engagement     EngagementBlock          `yaml:"engagement" json:"engagement"`
	Scope          *ScopeBlock              `yaml:"scope" json:"scope,omitempty"`
	Bugbounty      *bugbounty.BountyProgram `yaml:"bugbounty" json:"bugbounty,omitempty"`
	EnabledEngines []string                 `yaml:"enabled_engines" json:"enabled_engines"`
	Targets        []string                 `yaml:"targets" json:"targets"`
	RunDir         string                   `yaml:"run_dir" json:"run_dir"`
}

// ResolvedScope returns the single enforced ScopePolicy (bugbounty wins over scope).
func (c *EngagementConfig) ResolvedScope() (safety.ScopePolicy, error) {
	if c.Bugbounty != nil {
		return c.Bugbounty.ToScopePolicy(), nil
	}
	if c.Scope != nil {
		sp := safety.NewScopePolicy(c.Scope.Name, c.Scope.Allow, c.Scope.Deny)
		sp.ProhibitedActionKinds = c.Scope.ProhibitedActionKinds
		sp.ProhibitedRisk = c.Scope.ProhibitedRisk
		return sp, nil
	}
	return safety.ScopePolicy{}, errNoScope
}

var errNoScope = &configError{"engagement defines neither `scope` nor `bugbounty`"}

type configError struct{ msg string }

func (e *configError) Error() string { return e.msg }

// Authorization builds the EngagementAuthorization from the config.
func (c *EngagementConfig) Authorization() (safety.EngagementAuthorization, error) {
	scope, err := c.ResolvedScope()
	if err != nil {
		return safety.EngagementAuthorization{}, err
	}
	var risks []models.RiskTier
	for _, r := range c.Engagement.PreauthorizedRisk {
		risks = append(risks, models.RiskTier(r))
	}
	if len(risks) == 0 {
		risks = []models.RiskTier{models.RiskPassive}
	}
	e := c.Engagement
	return safety.EngagementAuthorization{
		EngagementID: e.EngagementID, Client: e.Client, AuthorizedBy: e.AuthorizedBy,
		AuthorizationRef: e.AuthorizationRef, ScopeName: scope.Name,
		ValidFrom: e.ValidFrom, ValidUntil: e.ValidUntil,
		PreauthorizedRisk: risks, Contact: e.Contact,
	}, nil
}

// TargetObjects returns the configured targets as Target values.
func (c *EngagementConfig) TargetObjects() []models.Target {
	out := make([]models.Target, 0, len(c.Targets))
	for _, t := range c.Targets {
		out = append(out, models.NewTarget(t))
	}
	return out
}

func (c *EngagementConfig) runDir() string {
	if c.RunDir == "" {
		return filepath.Join("runs", "default")
	}
	return c.RunDir
}

// AuditPath is where the hash-chained audit log lives.
func (c *EngagementConfig) AuditPath() string { return filepath.Join(c.runDir(), "audit.jsonl") }

// EvidencePath is where the evidence store persists.
func (c *EngagementConfig) EvidencePath() string { return filepath.Join(c.runDir(), "evidence.jsonl") }

// LoadEngagement reads an EngagementConfig from a YAML file.
func LoadEngagement(path string) (*EngagementConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg EngagementConfig
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}
