// Package bugbounty expresses a bug-bounty program as enforceable policy: a program's
// published scope and rules become a safety.ScopePolicy the guard enforces, so
// Cardinalize physically cannot act out of scope or use a prohibited technique. It also
// drafts submissions — but only from CONFIRMED findings.
//
// Go port of the Python cardinalize.bugbounty.
package bugbounty

import (
	"os"

	"gopkg.in/yaml.v3"

	"github.com/Autumn-27/artex/cardinalize/safety"
)

// ProgramRules are program constraints that map onto safety-layer prohibitions.
type ProgramRules struct {
	ProhibitedRisk           []string `yaml:"prohibited_risk" json:"prohibited_risk"`
	ProhibitedActionKinds    []string `yaml:"prohibited_action_kinds" json:"prohibited_action_kinds"`
	NoDoS                    bool     `yaml:"no_dos" json:"no_dos"`
	NoSocialEngineering      bool     `yaml:"no_social_engineering" json:"no_social_engineering"`
	NoAutomatedScanning      bool     `yaml:"no_automated_scanning" json:"no_automated_scanning"`
	RateLimitRPS             *float64 `yaml:"rate_limit_rps" json:"rate_limit_rps,omitempty"`
	RequiredTestAccountsOnly bool     `yaml:"required_test_accounts_only" json:"required_test_accounts_only"`
	Notes                    []string `yaml:"notes" json:"notes"`
}

// DefaultProgramRules mirrors the Python defaults (no_dos / no_social_engineering on).
func DefaultProgramRules() ProgramRules {
	return ProgramRules{NoDoS: true, NoSocialEngineering: true}
}

// DerivedProhibitions expands the rule flags into (prohibited kinds, prohibited risks).
func (r ProgramRules) DerivedProhibitions() ([]string, []string) {
	kinds := append([]string{}, r.ProhibitedActionKinds...)
	risks := append([]string{}, r.ProhibitedRisk...)
	if r.NoDoS {
		kinds = append(kinds, "dos", "stress_test", "load_test", "amplification")
	}
	if r.NoSocialEngineering {
		kinds = append(kinds, "phishing", "social_engineering", "vishing")
	}
	if r.NoAutomatedScanning {
		kinds = append(kinds, "automated_scan", "mass_scan")
	}
	return dedup(kinds), dedup(risks)
}

func dedup(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// BountyProgram is a program's published scope + rules.
type BountyProgram struct {
	Platform   string       `yaml:"platform" json:"platform"`
	Name       string       `yaml:"name" json:"name"`
	Handle     string       `yaml:"handle" json:"handle,omitempty"`
	URL        string       `yaml:"url" json:"url,omitempty"`
	InScope    []string     `yaml:"in_scope" json:"in_scope"`
	OutOfScope []string     `yaml:"out_of_scope" json:"out_of_scope"`
	Rules      ProgramRules `yaml:"rules" json:"rules"`
}

// ToScopePolicy turns the program into the enforced ScopePolicy.
func (p BountyProgram) ToScopePolicy() safety.ScopePolicy {
	kinds, risks := p.Rules.DerivedProhibitions()
	platform := p.Platform
	if platform == "" {
		platform = "self-hosted"
	}
	sp := safety.NewScopePolicy("bugbounty:"+platform+":"+p.Name, p.InScope, p.OutOfScope)
	sp.ProhibitedActionKinds = kinds
	sp.ProhibitedRisk = risks
	return sp
}

// LoadProgramYAML reads a BountyProgram from a YAML file.
func LoadProgramYAML(path string) (BountyProgram, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return BountyProgram{}, err
	}
	var p BountyProgram
	if err := yaml.Unmarshal(b, &p); err != nil {
		return BountyProgram{}, err
	}
	return p, nil
}
