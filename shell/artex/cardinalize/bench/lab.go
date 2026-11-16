// Package bench is Cardinalize's benchmark/evaluation harness: it measures the
// validators' detection rate and (crucially) false-positive rate against a set of
// labeled targets — deliberately-vulnerable endpoints that MUST be confirmed and benign
// controls that MUST NOT. This is XBOW's development methodology: you only improve what
// you measure, and a validator is only as valuable as its false-positive rate is low.
//
// The Lab is an in-process app so the benchmark is self-contained and reproducible; the
// same Runner also accepts externally-defined Cases pointing at real lab targets.
package bench

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"
)

// Lab is an in-process app exposing matched vulnerable + safe endpoints per vuln class.
type Lab struct{ srv *httptest.Server }

// URL returns the lab's base URL.
func (l *Lab) URL() string { return l.srv.URL }

// Close shuts the lab down.
func (l *Lab) Close() { l.srv.Close() }

func htmlEscape(s string) string {
	s = strings.ReplaceAll(s, "<", "&lt;")
	return strings.ReplaceAll(s, ">", "&gt;")
}

// NewLab starts the benchmark lab app.
func NewLab() *Lab {
	mux := http.NewServeMux()

	// ---- SQL injection ----
	mux.HandleFunc("/vuln/sqli", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case strings.Contains(id, "OR '1'='1"):
			io.WriteString(w, "rows: "+strings.Repeat("[row]", 50))
		case strings.Contains(id, "AND '1'='2"):
			io.WriteString(w, "rows: ")
		case strings.Contains(id, "'"):
			io.WriteString(w, "Error: you have an error in your SQL syntax near ''")
		default:
			io.WriteString(w, "rows: [row]")
		}
	})
	mux.HandleFunc("/safe/sqli", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "rows: [row]") // parameterized: identical regardless of input
	})

	// ---- reflected XSS ----
	mux.HandleFunc("/vuln/xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><body>Hi "+r.URL.Query().Get("name")+"</body></html>")
	})
	mux.HandleFunc("/safe/xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><body>Hi "+htmlEscape(r.URL.Query().Get("name"))+"</body></html>")
	})

	// ---- open redirect ----
	mux.HandleFunc("/vuln/redirect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("next"))
		w.WriteHeader(302)
	})
	mux.HandleFunc("/safe/redirect", func(w http.ResponseWriter, r *http.Request) {
		// only redirects to a fixed internal path, ignoring the param
		w.Header().Set("Location", "/home")
		w.WriteHeader(302)
	})

	// ---- path traversal / LFI ----
	mux.HandleFunc("/vuln/lfi", func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("file")
		if strings.Contains(f, "passwd") {
			io.WriteString(w, "root:x:0:0:root:/root:/bin/bash\n")
			return
		}
		io.WriteString(w, "file: "+f)
	})
	mux.HandleFunc("/safe/lfi", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "file: (sandboxed)") // never serves outside its jail
	})

	// ---- SSRF ----
	mux.HandleFunc("/vuln/ssrf", func(w http.ResponseWriter, r *http.Request) {
		if u := r.URL.Query().Get("url"); u != "" {
			c := &http.Client{Timeout: 3 * time.Second}
			if resp, err := c.Get(u); err == nil {
				resp.Body.Close()
			}
		}
		io.WriteString(w, "fetched")
	})
	mux.HandleFunc("/safe/ssrf", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "fetched nothing") // ignores the url param (allowlist)
	})

	return &Lab{srv: httptest.NewServer(mux)}
}

// DefaultCases returns the standard benchmark cases against a running lab: one
// vulnerable (must confirm) and one benign control (must not) per vuln class.
func (l *Lab) DefaultCases() []Case {
	base := l.URL()
	return []Case{
		{Name: "sqli-vuln", Kind: "sqli", URL: base + "/vuln/sqli?id=1", Param: "id", Vulnerable: true},
		{Name: "sqli-safe", Kind: "sqli", URL: base + "/safe/sqli?id=1", Param: "id", Vulnerable: false},
		{Name: "xss-vuln", Kind: "xss", URL: base + "/vuln/xss?name=x", Param: "name", Vulnerable: true},
		{Name: "xss-safe", Kind: "xss", URL: base + "/safe/xss?name=x", Param: "name", Vulnerable: false},
		{Name: "redirect-vuln", Kind: "redirect", URL: base + "/vuln/redirect?next=x", Param: "next", Vulnerable: true},
		{Name: "redirect-safe", Kind: "redirect", URL: base + "/safe/redirect?next=x", Param: "next", Vulnerable: false},
		{Name: "lfi-vuln", Kind: "lfi", URL: base + "/vuln/lfi?file=x", Param: "file", Vulnerable: true},
		{Name: "lfi-safe", Kind: "lfi", URL: base + "/safe/lfi?file=x", Param: "file", Vulnerable: false},
		{Name: "ssrf-vuln", Kind: "ssrf", URL: base + "/vuln/ssrf?url=x", Param: "url", Vulnerable: true},
		{Name: "ssrf-safe", Kind: "ssrf", URL: base + "/safe/ssrf?url=x", Param: "url", Vulnerable: false},
	}
}
