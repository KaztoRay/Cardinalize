package probe

import (
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// classToKind maps a finding's vuln_class (or CWE) to a canonical probe kind.
var classToKind = map[string]string{
	"sqli": "sqli", "sql_injection": "sqli", "cwe-89": "sqli",
	"xss": "xss", "reflected_xss": "xss", "stored_xss": "xss", "cwe-79": "xss",
	"ssrf": "ssrf", "cwe-918": "ssrf",
	"open_redirect": "redirect", "redirect": "redirect", "cwe-601": "redirect",
	"path_traversal": "lfi", "directory_traversal": "lfi", "lfi": "lfi", "cwe-22": "lfi",
}

// kindFor resolves a probe kind from a finding's class then CWE.
func kindFor(f models.Finding) (string, bool) {
	if k, ok := classToKind[strings.ToLower(strings.TrimSpace(f.VulnClass))]; ok {
		return k, true
	}
	if f.CWE != "" {
		if k, ok := classToKind[strings.ToLower(f.CWE)]; ok {
			return k, true
		}
	}
	return "", false
}

// KindFor resolves a canonical probe kind from a finding's vuln class and/or CWE
// ("CWE-89"), or ("", false) when no validator covers it.
func KindFor(vulnClass, cwe string) (string, bool) {
	if k, ok := classToKind[strings.ToLower(strings.TrimSpace(vulnClass))]; ok {
		return k, true
	}
	if cwe != "" {
		if k, ok := classToKind[strings.ToLower(strings.TrimSpace(cwe))]; ok {
			return k, true
		}
	}
	return "", false
}

// TargetFromURL parses a raw URL into a probe Target, choosing the parameter to inject.
// Preference: paramHint if present in the query, else the first query parameter. Returns
// ok=false when the URL carries no query parameter to inject into.
func TargetFromURL(rawURL, paramHint, method string, headers map[string]string) (Target, bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return Target{}, false
	}
	q := u.Query()
	if len(q) == 0 {
		return Target{}, false
	}
	param := ""
	if paramHint != "" {
		if _, ok := q[paramHint]; ok {
			param = paramHint
		}
	}
	if param == "" {
		// first query key in a stable order
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		// url.Values has no order; pick lexicographically smallest for determinism
		param = keys[0]
		for _, k := range keys {
			if k < param {
				param = k
			}
		}
	}
	return Target{URL: rawURL, Param: param, Method: method, Headers: headers}, true
}

// Build constructs the validator for a probe kind + target, or (nil, false) if there is
// no validator for that kind.
func Build(kind string, t Target, http *HTTPTool) (verification.VerificationProbe, bool) {
	switch kind {
	case "sqli":
		return NewSQLiProbe(http, t), true
	case "xss":
		return NewXSSProbe(http, t), true
	case "ssrf":
		return NewSSRFProbe(http, t, ""), true
	case "redirect":
		return NewOpenRedirectProbe(http, t, ""), true
	case "lfi":
		return NewPathTraversalProbe(http, t), true
	default:
		return nil, false
	}
}

// ForFinding builds the deterministic validator for a finding: it resolves the probe
// kind from the finding's class/CWE and the injection point from the finding's target
// URL. Returns (nil, false) when no validator applies or the target has no injectable
// parameter — in which case the verifier stays at best PLAUSIBLE, never CONFIRMED.
func ForFinding(f models.Finding, http *HTTPTool) (verification.VerificationProbe, bool) {
	kind, ok := kindFor(f)
	if !ok {
		return nil, false
	}
	t, ok := TargetFromURL(f.Target.Value, "", "", nil)
	if !ok {
		return nil, false
	}
	return Build(kind, t, http)
}
