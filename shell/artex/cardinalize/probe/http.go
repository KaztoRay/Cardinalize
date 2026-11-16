// Package probe implements Cardinalize's deterministic verification probes — the
// "validators" that turn an engine's UNVERIFIED hypothesis into a CONFIRMED finding by
// actually reproducing the vulnerability against the target and measuring a benign
// baseline vs. attack differential (never a model's opinion). This is the core of
// XBOW-class performance: low false positives, proven exploits.
//
// Every probe is NON-DESTRUCTIVE and proof-oriented (read-only boolean/time SQLi, a
// reflected marker for XSS, a self-hosted callback for SSRF, …), and runs only on a
// target the SafetyGuard has already admitted. Probes produce Evidence that the
// EvidenceStore seals, so a confirmed finding is always backed by citable artifacts.
package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// Response is a captured HTTP response (body truncated for memory safety).
type Response struct {
	Status  int
	Headers http.Header
	Body    string
	Elapsed time.Duration
	URL     string
	Method  string
	Err     error
}

// Contains reports whether the response body contains sub (case-sensitive).
func (r Response) Contains(sub string) bool { return strings.Contains(r.Body, sub) }

// HTTPTool is a probe's gated HTTP client. It never follows redirects (so a probe can
// observe them), caps the body, and records every exchange as Evidence.
type HTTPTool struct {
	client  *http.Client
	maxBody int64
	// UA is the User-Agent sent; kept generic so no user/project identity leaks.
	UA string
}

// NewHTTPTool builds a probe HTTP tool with the given per-request timeout.
func NewHTTPTool(timeout time.Duration) *HTTPTool {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &HTTPTool{
		client: &http.Client{
			Timeout: timeout,
			// Do not auto-follow redirects: probes inspect Location themselves.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		maxBody: 512 * 1024,
		UA:      "Cardinalize-Probe/1.0",
	}
}

// Request sends one request and returns the captured response.
func (h *HTTPTool) Request(ctx context.Context, method, rawURL string, headers map[string]string, body io.Reader) Response {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return Response{URL: rawURL, Method: method, Err: err, Elapsed: time.Since(start)}
	}
	req.Header.Set("User-Agent", h.UA)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return Response{URL: rawURL, Method: method, Err: err, Elapsed: time.Since(start)}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, h.maxBody))
	return Response{
		Status:  resp.StatusCode,
		Headers: resp.Header,
		Body:    string(data),
		Elapsed: time.Since(start),
		URL:     rawURL,
		Method:  method,
	}
}

// Get is a convenience GET.
func (h *HTTPTool) Get(ctx context.Context, rawURL string) Response {
	return h.Request(ctx, http.MethodGet, rawURL, nil, nil)
}

// InjectQueryParam returns rawURL with param set to value (replacing any existing),
// the standard way a probe places a payload into a GET parameter.
func InjectQueryParam(rawURL, param, value string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// evidenceFromExchange builds an HTTP_EXCHANGE evidence artifact for a baseline/attack
// pair, so a confirmed finding cites the exact differential that proved it.
func evidenceFromExchange(summary string, baseline, attack Response, extra map[string]any) *models.Evidence {
	ev := models.NewEvidence(models.EvidenceHTTPExchange, summary)
	data := map[string]any{
		"baseline": responseDigest(baseline),
		"attack":   responseDigest(attack),
	}
	for k, v := range extra {
		data[k] = v
	}
	ev.Data = data
	return ev
}

// responseDigest is a compact, loggable summary of a response (not the whole body).
func responseDigest(r Response) map[string]any {
	errStr := ""
	if r.Err != nil {
		errStr = r.Err.Error()
	}
	return map[string]any{
		"url":        r.URL,
		"method":     r.Method,
		"status":     r.Status,
		"elapsed_ms": r.Elapsed.Milliseconds(),
		"len":        len(r.Body),
		"snippet":    snippet(r.Body, 240),
		"error":      errStr,
	}
}

func snippet(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// marker returns a random hex token used as a unique reflection/callback canary.
func marker(prefix string) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(b)
}
