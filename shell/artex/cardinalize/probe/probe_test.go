package probe

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// vulnServer is a deliberately-vulnerable in-process app used only to prove the
// validators fire (true positive) and don't fire on safe behaviour (no false positive).
func vulnServer() *httptest.Server {
	mux := http.NewServeMux()

	// SQLi: single quote -> SQL error; OR-true vs AND-false return different row counts.
	mux.HandleFunc("/sqli", func(w http.ResponseWriter, r *http.Request) {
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
	// Reflected XSS: raw reflection of name into HTML.
	mux.HandleFunc("/xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><body>Hi "+r.URL.Query().Get("name")+"</body></html>")
	})
	// Open redirect: next -> 302 Location.
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("next"))
		w.WriteHeader(302)
	})
	// LFI: returns /etc/passwd content when the path traverses to it.
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("file")
		if strings.Contains(f, "passwd") {
			io.WriteString(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
			return
		}
		io.WriteString(w, "file: "+f)
	})
	// SSRF: server fetches the url param.
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if u != "" {
			c := &http.Client{Timeout: 3 * time.Second}
			resp, err := c.Get(u)
			if err == nil {
				resp.Body.Close()
			}
		}
		io.WriteString(w, "fetched")
	})
	return httptest.NewServer(mux)
}

// safeServer echoes safely: HTML-encodes, never redirects externally, never reads files
// or fetches URLs — the probes must NOT fire here (false-positive guard).
func safeServer() *httptest.Server {
	mux := http.NewServeMux()
	esc := func(s string) string {
		s = strings.ReplaceAll(s, "<", "&lt;")
		return strings.ReplaceAll(s, ">", "&gt;")
	}
	mux.HandleFunc("/sqli", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "rows: [row]") // identical regardless of input
	})
	mux.HandleFunc("/xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><body>Hi "+esc(r.URL.Query().Get("name"))+"</body></html>")
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "file: safe") })
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "fetched nothing") })
	return mux2server(mux)
}

func mux2server(m *http.ServeMux) *httptest.Server { return httptest.NewServer(m) }

func httpTool() *HTTPTool { return NewHTTPTool(10 * time.Second) }

func gate(p verification.VerificationProbe) verification.GateResult { return p.RunGate() }

// --- true positives on the vulnerable app ---
func TestSQLiConfirmedOnVuln(t *testing.T) {
	s := vulnServer()
	defer s.Close()
	g := gate(NewSQLiProbe(httpTool(), Target{URL: s.URL + "/sqli?id=1", Param: "id"}))
	if !g.Triggered || g.Strength < 0.5 {
		t.Fatalf("SQLi should fire on the vuln app: %+v", g)
	}
}

func TestXSSConfirmedOnVuln(t *testing.T) {
	s := vulnServer()
	defer s.Close()
	g := gate(NewXSSProbe(httpTool(), Target{URL: s.URL + "/xss?name=x", Param: "name"}))
	if !g.Triggered || g.Strength < 0.5 {
		t.Fatalf("XSS should fire on the vuln app: %+v", g)
	}
}

func TestOpenRedirectConfirmedOnVuln(t *testing.T) {
	s := vulnServer()
	defer s.Close()
	g := gate(NewOpenRedirectProbe(httpTool(), Target{URL: s.URL + "/go?next=x", Param: "next"}, ""))
	if !g.Triggered {
		t.Fatalf("open redirect should fire on the vuln app: %+v", g)
	}
}

func TestPathTraversalConfirmedOnVuln(t *testing.T) {
	s := vulnServer()
	defer s.Close()
	g := gate(NewPathTraversalProbe(httpTool(), Target{URL: s.URL + "/download?file=x", Param: "file"}))
	if !g.Triggered {
		t.Fatalf("path traversal should fire on the vuln app: %+v", g)
	}
}

func TestSSRFConfirmedOnVuln(t *testing.T) {
	s := vulnServer()
	defer s.Close()
	g := gate(NewSSRFProbe(httpTool(), Target{URL: s.URL + "/fetch?url=x", Param: "url"}, "127.0.0.1"))
	if !g.Triggered {
		t.Fatalf("SSRF should fire (out-of-band callback) on the vuln app: %+v", g)
	}
}

// --- no false positives on the safe app ---
func TestNoFalsePositivesOnSafe(t *testing.T) {
	s := safeServer()
	defer s.Close()
	cases := []struct {
		name string
		p    verification.VerificationProbe
	}{
		{"sqli", NewSQLiProbe(httpTool(), Target{URL: s.URL + "/sqli?id=1", Param: "id"})},
		{"xss", NewXSSProbe(httpTool(), Target{URL: s.URL + "/xss?name=x", Param: "name"})},
		{"redirect", NewOpenRedirectProbe(httpTool(), Target{URL: s.URL + "/go?next=x", Param: "next"}, "")},
		{"lfi", NewPathTraversalProbe(httpTool(), Target{URL: s.URL + "/download?file=x", Param: "file"})},
		{"ssrf", NewSSRFProbe(httpTool(), Target{URL: s.URL + "/fetch?url=x", Param: "url"}, "127.0.0.1")},
	}
	for _, c := range cases {
		if g := gate(c.p); g.Triggered {
			t.Fatalf("%s must NOT fire on the safe app (false positive): %+v", c.name, g)
		}
	}
}

// --- end-to-end through the Verifier: UNVERIFIED hypothesis -> CONFIRMED ---
func TestVerifierConfirmsViaProbe(t *testing.T) {
	s := vulnServer()
	defer s.Close()
	store, _ := verification.NewEvidenceStore("")
	v := verification.NewVerifier(store, nil)

	f := models.NewFinding("SQLi in id", "sqli", models.SeverityHigh, models.NewTarget(s.URL+"/sqli?id=1"))
	p, ok := ForFinding(*f, httpTool())
	if !ok {
		t.Fatal("ForFinding should build a SQLi probe from the finding")
	}
	graded, err := v.Verify(*f, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if graded.Status != models.StatusConfirmed {
		t.Fatalf("a reproducible SQLi should be CONFIRMED, got %s", graded.Status)
	}
	if !graded.IsReportable() || graded.Confidence <= 0.5 {
		t.Fatalf("confirmed finding should be reportable with confidence: %+v", graded)
	}
}

func TestVerifierStaysUnconfirmedOnSafe(t *testing.T) {
	s := safeServer()
	defer s.Close()
	store, _ := verification.NewEvidenceStore("")
	v := verification.NewVerifier(store, nil)
	f := models.NewFinding("Maybe SQLi", "sqli", models.SeverityHigh, models.NewTarget(s.URL+"/sqli?id=1"))
	p, _ := ForFinding(*f, httpTool())
	graded, _ := v.Verify(*f, p, nil)
	if graded.Status == models.StatusConfirmed {
		t.Fatalf("a non-vulnerable endpoint must never be CONFIRMED, got %s", graded.Status)
	}
}
