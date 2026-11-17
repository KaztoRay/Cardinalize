package server

import "testing"

// cleanScopeToken must normalize the many shapes a bounty policy lists in-scope
// assets in — especially wildcards (*.example.com), which many programs use as the
// ONLY scope entry. A leftover leading dot made classifyTarget reject them, so the
// whole program mapped to an empty scope ("no enforceable web scope").
func TestCleanScopeToken(t *testing.T) {
	cases := map[string]string{
		"*.example.com":            "example.com",
		"*.sub.example.com":        "sub.example.com",
		".example.com":             "example.com",
		"example.com":              "example.com",
		"api.example.com":          "api.example.com",
		"`*.example.com`":          "example.com",
		"*.example.com (web)":      "example.com",
		"*.example.com - main":     "example.com",
		"https://app.example.com/": "https://app.example.com/", // scheme kept; classifyTarget parses it
		"198.51.100.0/24":          "198.51.100.0/24",
		"*":                        "",
		"":                         "",
	}
	for in, want := range cases {
		if got := cleanScopeToken(in); got != want {
			t.Errorf("cleanScopeToken(%q) = %q, want %q", in, got, want)
		}
	}
}

// Wildcard and apex tokens must both classify to an enforceable scope entry.
func TestClassifyTargetWildcardApex(t *testing.T) {
	for _, in := range []string{"*.example.com", "example.com"} {
		tok := cleanScopeToken(in)
		e, err := classifyTarget(tok)
		if err != nil {
			t.Fatalf("classifyTarget(%q from %q) errored: %v", tok, in, err)
		}
		if e.Value != "example.com" || e.Kind != "root_domain" {
			t.Fatalf("classifyTarget(%q) = %+v, want root_domain example.com", tok, e)
		}
	}
}
