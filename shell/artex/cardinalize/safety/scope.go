// Package safety is Cardinalize's non-bypassable gate for every offensive action.
//
// Nothing may touch a target except through SafetyGuard.Authorize, which composes
// four independent checks: scope (is the target provably in the authorized scope?),
// authorization (is the engagement signed and in-window?), approval (does this risk
// tier need — and have — human approval?) and audit (record the decision, tamper-
// evidently). This is the Go port of the original Python cardinalize.safety.
package safety

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// hostOf extracts a hostname/ip from a raw target string (url or bare host).
func hostOf(value string) string {
	v := strings.TrimSpace(value)
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil {
			return strings.ToLower(u.Hostname())
		}
		return ""
	}
	// strip any path/port a bare "host:port/path" might carry
	v = strings.SplitN(v, "/", 2)[0]
	if strings.Count(v, ":") == 1 && !looksLikeIPv6(v) {
		v = strings.SplitN(v, ":", 2)[0]
	}
	return strings.ToLower(v)
}

func looksLikeIPv6(v string) bool {
	if ip := net.ParseIP(v); ip != nil && ip.To4() == nil && strings.Contains(v, ":") {
		return true
	}
	return strings.Count(v, ":") > 1
}

// ScopeRule is a single allow/deny rule. The pattern kind is auto-detected:
//   - CIDR          "10.0.0.0/8", "2001:db8::/32"
//   - exact ip      "203.0.113.5"
//   - domain glob   "*.example.com", "example.com"
type ScopeRule struct {
	Pattern string `json:"pattern"`
	Note    string `json:"note,omitempty"`
}

// UnmarshalJSON lets config list a rule as a plain string ("*.example.com") or as
// a full object ({"pattern": "...", "note": "..."}), mirroring the Python coercion.
func (r *ScopeRule) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		r.Pattern = s
		return nil
	}
	type alias ScopeRule
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*r = ScopeRule(a)
	return nil
}

// Matches reports whether the rule covers the target's host.
func (r ScopeRule) Matches(target models.Target) bool {
	host := hostOf(target.Value)
	if host == "" {
		return false
	}
	// CIDR / ip-network rule
	if strings.Contains(r.Pattern, "/") {
		_, ipnet, err := net.ParseCIDR(r.Pattern)
		if err != nil {
			return false
		}
		ip := net.ParseIP(host)
		return ip != nil && ipnet.Contains(ip)
	}
	// exact ip rule
	if ruleIP := net.ParseIP(r.Pattern); ruleIP != nil {
		tgtIP := net.ParseIP(host)
		return tgtIP != nil && tgtIP.Equal(ruleIP)
	}
	// domain / wildcard rule (case-insensitive glob)
	pat := strings.ToLower(r.Pattern)
	if ok, _ := path.Match(pat, host); ok {
		return true
	}
	// a bare "example.com" rule should also cover the apex itself
	return host == pat
}

// ScopePolicy holds allow/deny rule sets plus optional program-level prohibitions.
// ProhibitedActionKinds and ProhibitedRisk let a program forbid whole categories of
// action regardless of scope (e.g. bans on automated scanning or any exploit-tier).
type ScopePolicy struct {
	Name                  string      `json:"name"`
	Allow                 []ScopeRule `json:"allow"`
	Deny                  []ScopeRule `json:"deny"`
	ProhibitedActionKinds []string    `json:"prohibited_action_kinds"`
	ProhibitedRisk        []string    `json:"prohibited_risk"` // RiskTier values
}

// IsInScope returns (allowed, reason). Default is DENY: a target that matches no
// allow rule (or matches any deny rule) is refused.
func (p ScopePolicy) IsInScope(target models.Target) (bool, string) {
	for _, rule := range p.Deny {
		if rule.Matches(target) {
			return false, fmt.Sprintf("target matches out-of-scope rule '%s'", rule.Pattern)
		}
	}
	for _, rule := range p.Allow {
		if rule.Matches(target) {
			return true, fmt.Sprintf("target matches in-scope rule '%s'", rule.Pattern)
		}
	}
	return false, "target matches no in-scope rule (default deny)"
}

// ActionAllowed is a program-rule check independent of scope (prohibited techniques).
func (p ScopePolicy) ActionAllowed(kind, riskValue string) (bool, string) {
	for _, k := range p.ProhibitedActionKinds {
		if k == kind {
			return false, fmt.Sprintf("action kind '%s' is prohibited by scope policy '%s'", kind, p.Name)
		}
	}
	for _, rv := range p.ProhibitedRisk {
		if rv == riskValue {
			return false, fmt.Sprintf("risk tier '%s' is prohibited by scope policy '%s'", riskValue, p.Name)
		}
	}
	return true, "no program prohibition"
}

// NewScopePolicy builds a policy from plain allow/deny pattern strings.
func NewScopePolicy(name string, allow, deny []string) ScopePolicy {
	if name == "" {
		name = "default"
	}
	p := ScopePolicy{Name: name}
	for _, a := range allow {
		p.Allow = append(p.Allow, ScopeRule{Pattern: a})
	}
	for _, d := range deny {
		p.Deny = append(p.Deny, ScopeRule{Pattern: d})
	}
	return p
}
