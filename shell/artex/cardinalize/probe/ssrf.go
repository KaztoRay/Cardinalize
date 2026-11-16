package probe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cardinalize/verification"
)

// SSRFProbe proves Server-Side Request Forgery out-of-band: it stands up a one-shot
// local HTTP listener, injects a URL pointing at that listener (with a unique marker)
// into the target parameter, and confirms the TARGET itself calls back. A callback is
// unforgeable proof the server fetched an attacker-controlled URL.
//
// The advertised host defaults to 127.0.0.1 (works for local/benchmark targets); set
// CARDINALIZE_OAST_HOST to a publicly reachable host/IP for remote targets behind the
// network from the probe.
type SSRFProbe struct {
	base
	advertiseHost string
	wait          time.Duration
}

// NewSSRFProbe builds an SSRF validator. advertiseHost "" → CARDINALIZE_OAST_HOST or
// 127.0.0.1.
func NewSSRFProbe(http *HTTPTool, t Target, advertiseHost string) *SSRFProbe {
	if advertiseHost == "" {
		advertiseHost = os.Getenv("CARDINALIZE_OAST_HOST")
	}
	if advertiseHost == "" {
		advertiseHost = "127.0.0.1"
	}
	return &SSRFProbe{base: newBase(http, t), advertiseHost: advertiseHost, wait: 8 * time.Second}
}

// RunGate stands up the callback listener, injects its URL, and waits for the target
// to call back.
func (p *SSRFProbe) RunGate() verification.GateResult {
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return verification.GateResult{Triggered: false, Detail: "could not open OAST listener: " + err.Error()}
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	mk := marker("czs")
	hit := make(chan string, 4)
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, mk) {
				select {
				case hit <- r.RemoteAddr:
				default:
				}
			}
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	callbackURL := fmt.Sprintf("http://%s:%d/%s", p.advertiseHost, port, mk)

	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	attack := p.send(ctx, callbackURL)

	var from string
	triggered := false
	select {
	case from = <-hit:
		triggered = true
	case <-time.After(p.wait):
	}

	strength := 0.0
	detail := "no out-of-band callback received"
	if triggered {
		strength = 0.95
		detail = "SSRF: the target server fetched the attacker-controlled callback URL (out-of-band proof)"
	}
	return verification.GateResult{
		Triggered: triggered,
		Strength:  strength,
		Detail:    detail,
		Baseline:  map[string]any{"callback_url": callbackURL},
		Attack: map[string]any{
			"response":      responseDigest(attack),
			"callback_from": from,
			"marker":        mk,
		},
	}
}
