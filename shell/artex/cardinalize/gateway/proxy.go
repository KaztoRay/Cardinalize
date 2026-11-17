package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// hopByHop headers must not be forwarded (RFC 7230 §6.1).
var hopByHop = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true,
	"proxy-authorization": true, "te": true, "trailers": true,
	"transfer-encoding": true, "upgrade": true, "content-length": true, "host": true,
}

// filterRequestHeaders drops hop-by-hop and client auth headers before injection.
func filterRequestHeaders(in http.Header) http.Header {
	out := http.Header{}
	for k, vs := range in {
		lk := strings.ToLower(k)
		if hopByHop[lk] || lk == "x-api-key" || lk == "authorization" || lk == "anthropic-version" {
			continue
		}
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	return out
}

// injectClaudeHeaders sets the Claude OAuth bearer + required betas (merging any the
// client already asked for), dropping x-api-key.
func injectClaudeHeaders(base http.Header, token string, cfg ClaudeConfig) http.Header {
	out := base.Clone()
	if out == nil {
		out = http.Header{}
	}
	out.Set("authorization", "Bearer "+token)
	out.Set("anthropic-version", cfg.AnthropicVersion)
	betas := []string{}
	for _, b := range strings.Split(out.Get("anthropic-beta"), ",") {
		if b = strings.TrimSpace(b); b != "" {
			betas = append(betas, b)
		}
	}
	has := false
	for _, b := range betas {
		if b == cfg.OAuthBeta {
			has = true
		}
	}
	if !has {
		betas = append([]string{cfg.OAuthBeta}, betas...)
	}
	out.Set("anthropic-beta", strings.Join(betas, ","))
	out.Set("content-type", "application/json")
	return out
}

// injectChatGPTHeaders sets the ChatGPT OAuth bearer + account/originator headers.
func injectChatGPTHeaders(base http.Header, token, accountID string, cfg ChatGPTConfig) http.Header {
	out := base.Clone()
	if out == nil {
		out = http.Header{}
	}
	out.Set("authorization", "Bearer "+token)
	out.Set("chatgpt-account-id", accountID)
	out.Set("originator", cfg.Originator)
	out.Set("openai-beta", "responses=experimental")
	out.Set("content-type", "application/json")
	return out
}

// rewriteClaudeBody ensures the Anthropic request's system prompt leads with the
// Claude Code identity the OAuth backend requires. Non-JSON or disabled → unchanged.
// stripClaudeUnsupportedParams removes request parameters that the newer Claude
// models reject — notably `temperature` (deprecated on Opus 4.6+/5.x, returns a 400
// "`temperature` is deprecated for this model") and `top_p` — so a request built for
// older models does not fail. An unparseable body passes through unchanged.
func stripClaudeUnsupportedParams(body []byte) []byte {
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return body
	}
	changed := false
	for _, k := range []string{"temperature", "top_p"} {
		if _, ok := payload[k]; ok {
			delete(payload, k)
			changed = true
		}
	}
	if !changed {
		return body
	}
	if out, err := json.Marshal(payload); err == nil {
		return out
	}
	return body
}

func rewriteClaudeBody(body []byte, cfg ClaudeConfig) []byte {
	if !cfg.SpoofSystem {
		return body
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return body
	}
	lead := cfg.ClaudeCodeSystem
	switch system := payload["system"].(type) {
	case nil:
		payload["system"] = lead
	case string:
		if strings.TrimSpace(system) == "" {
			payload["system"] = lead
		} else if !strings.HasPrefix(strings.TrimLeft(system, " \t\n"), lead) {
			payload["system"] = lead + "\n\n" + system
		} else {
			return body
		}
	case []any:
		firstText := ""
		for _, b := range system {
			if m, ok := b.(map[string]any); ok && m["type"] == "text" {
				firstText, _ = m["text"].(string)
				break
			}
		}
		if !strings.HasPrefix(strings.TrimLeft(firstText, " \t\n"), lead) {
			payload["system"] = append([]any{map[string]any{"type": "text", "text": lead}}, system...)
		} else {
			return body
		}
	default:
		return body
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return body
	}
	return out
}

// loginSession holds in-flight PKCE state.
type loginSession struct {
	provider string
	verifier string
	state    string
}

// loginManager tracks in-flight OAuth logins (manual-paste flow for both providers,
// which works cross-machine where a localhost callback can't be reached).
type loginManager struct {
	app      *App
	mu       sync.Mutex
	sessions map[string]*loginSession
}

func newLoginManager(app *App) *loginManager {
	return &loginManager{app: app, sessions: map[string]*loginSession{}}
}

func (m *loginManager) start(provider string) map[string]any {
	verifier, challenge := generatePKCE()
	state := createState()
	loginID := createState()
	var authURL, hint string
	if provider == claudeProvider {
		authURL = m.app.claude.authorizeURL(challenge, state)
		hint = "Authorize in the browser, then paste the code (code#state) back."
	} else {
		authURL = m.app.chatgpt.authorizeURL(challenge, state)
		hint = "Authorize in the browser, then paste the full redirect URL (or code#state) back."
	}
	m.mu.Lock()
	m.sessions[loginID] = &loginSession{provider: provider, verifier: verifier, state: state}
	m.mu.Unlock()
	return map[string]any{"login_id": loginID, "authorize_url": authURL, "instructions": hint}
}

func (m *loginManager) complete(provider, loginID, pasted string) (map[string]any, error) {
	m.mu.Lock()
	sess := m.sessions[loginID]
	m.mu.Unlock()
	if sess == nil || sess.provider != provider {
		return nil, oerr("unknown_login", "login session not found or expired")
	}
	code, returnedState := parseRedirectInput(pasted)
	if code == "" {
		return nil, oerr("no_code", "no authorization code found")
	}
	if returnedState != "" && returnedState != sess.state {
		return nil, oerr("state_mismatch", "state did not match; possible CSRF")
	}
	if provider == claudeProvider {
		rec, err := m.app.claude.exchangeCode(code, sess.verifier, sess.state)
		if err != nil {
			return nil, err
		}
		if err := m.app.claude.saveRecord(rec); err != nil {
			return nil, err
		}
	} else {
		rec, err := m.app.chatgpt.exchangeCode(code, sess.verifier)
		if err != nil {
			return nil, err
		}
		if err := m.app.chatgpt.saveRecord(rec); err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	delete(m.sessions, loginID)
	m.mu.Unlock()
	return map[string]any{"ok": true, "provider": provider}, nil
}

// App is the gateway application: token holders, login manager and upstream client.
type App struct {
	cfg     Config
	claude  *claudeOAuth
	chatgpt *chatGPTOAuth
	logins  *loginManager
	client  *http.Client
}

// NewApp builds a gateway app from config.
func NewApp(cfg Config) *App {
	a := &App{
		cfg:     cfg,
		claude:  newClaudeOAuth(cfg.Claude),
		chatgpt: newChatGPTOAuth(cfg.ChatGPT),
		client:  &http.Client{Timeout: time.Duration(cfg.TimeoutS) * time.Second},
	}
	a.logins = newLoginManager(a)
	return a
}

// Status reports endpoints, per-provider auth state and selectable models.
func (a *App) Status() map[string]any {
	c := a.claude.readRecord()
	g := a.chatgpt.readRecord()
	provState := func(rec map[string]any, accountKey bool) map[string]any {
		s := map[string]any{"authenticated": rec != nil}
		if rec != nil {
			s["expires_at"] = rec["expires_at"]
			if accountKey {
				s["account_id"] = rec["account_id"]
			} else {
				s["scope"] = rec["scope"]
			}
		} else if accountKey {
			s["account_id"] = nil
		} else {
			s["scope"] = nil
		}
		return s
	}
	return map[string]any{
		"base_url": a.cfg.BaseURL(),
		"endpoints": map[string]any{
			"claude":  map[string]any{"format": "anthropic", "base_url": a.cfg.ClaudeBaseURL()},
			"chatgpt": map[string]any{"format": "openai-responses", "base_url": a.cfg.ChatGPTBaseURL()},
		},
		"providers": map[string]any{
			"claude":  provState(c, false),
			"chatgpt": provState(g, true),
		},
		"models": Models(),
	}
}

func (a *App) forwardClaude(w http.ResponseWriter, r *http.Request, subPath string) {
	token, err := a.claude.validToken()
	if err != nil {
		writeGatewayError(w, err, http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if strings.HasSuffix(subPath, "/messages") {
		body = rewriteClaudeBody(body, a.cfg.Claude)
		body = stripClaudeUnsupportedParams(body)
	}
	headers := injectClaudeHeaders(filterRequestHeaders(r.Header), token, a.cfg.Claude)
	a.proxyTo(w, r, a.cfg.Claude.BackendURL+subPath, headers, body, nil)
}

func (a *App) forwardChatGPT(w http.ResponseWriter, r *http.Request, subPath string) {
	token, accountID, err := a.chatgpt.validToken()
	if err != nil {
		writeGatewayError(w, err, http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(r.Body)
	headers := injectChatGPTHeaders(filterRequestHeaders(r.Header), token, accountID, a.cfg.ChatGPT)
	upstream := a.cfg.ChatGPT.BackendURL + subPath
	// The Codex backend serves streaming responses only: a non-streaming /responses
	// call is rejected with "Stream must be set to true". Many callers do a one-shot
	// non-streaming Complete(); transparently upgrade those to streaming and coalesce
	// the SSE back into the single JSON body they expect, so every caller works
	// against a ChatGPT subscription without each one having to stream itself.
	if strings.HasSuffix(subPath, "/responses") {
		// The Codex backend rejects some OpenAI params the client may send
		// (e.g. "Unsupported parameter: temperature"); drop them first.
		body = sanitizeResponsesBody(body)
		if upgraded, ok := forceStreamBody(body); ok {
			a.proxyChatGPTCoalesced(w, r, upstream, headers, upgraded)
			return
		}
	}
	a.proxyTo(w, r, upstream, headers, body, a.enrichChatGPTError)
}

// codexUnsupportedParams are request fields the ChatGPT-subscription Codex backend
// rejects (it is stricter than the public OpenAI Responses API). norma emits
// temperature from a caller's Temperature; the subscription returns 400 for it.
var codexUnsupportedParams = []string{"temperature", "top_p"}

// sanitizeResponsesBody drops params the Codex backend does not support, leaving a
// non-JSON body unchanged.
func sanitizeResponsesBody(body []byte) []byte {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	changed := false
	for _, k := range codexUnsupportedParams {
		if _, ok := m[k]; ok {
			delete(m, k)
			changed = true
		}
	}
	if !changed {
		return body
	}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// forceStreamBody upgrades a non-streaming /responses request body to streaming
// (stream:true, store:false — both required by the Codex backend). Returns ok=false
// when the body is not JSON or already streaming, so those pass through untouched.
func forceStreamBody(body []byte) ([]byte, bool) {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return nil, false
	}
	if s, ok := m["stream"].(bool); ok && s {
		return nil, false // already streaming — normal passthrough streams it
	}
	m["stream"] = true
	m["store"] = false
	out, err := json.Marshal(m)
	if err != nil {
		return nil, false
	}
	return out, true
}

// proxyChatGPTCoalesced sends an upgraded streaming request and returns the final
// non-streaming JSON the caller expects, extracted from the SSE response.completed
// event. Error responses are enriched like the normal path.
func (a *App) proxyChatGPTCoalesced(w http.ResponseWriter, r *http.Request, upstream string, headers http.Header, body []byte) {
	headers = headers.Clone()
	headers.Set("accept", "text/event-stream")
	resp, err := a.doUpstream(r.Context(), r.Method, upstream, headers, body)
	if err != nil {
		writeGatewayError(w, oerr("upstream_error", err.Error()), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		raw = a.enrichChatGPTError(resp.StatusCode, raw)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		return
	}
	final, ferr := coalesceResponsesSSE(resp.Body)
	if ferr != nil {
		writeGatewayError(w, oerr("stream_coalesce_error", ferr.Error()), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(final)
}

// coalesceResponsesSSE reads an OpenAI-Responses SSE stream and returns the final
// response object — the body of the response.completed event, which has the exact
// shape a non-streaming /responses call returns (output, usage, status). A failure
// event is returned as an {"error":{"message":…}} body so the caller surfaces it.
func coalesceResponsesSSE(r io.Reader) ([]byte, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20) // completed event can be large
	var completed json.RawMessage
	var failedMsg string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		var ev struct {
			Type     string          `json:"type"`
			Response json.RawMessage `json:"response"`
			Error    *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(data), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "response.completed":
			if len(ev.Response) > 0 {
				completed = ev.Response
			}
		case "response.failed", "error":
			if len(ev.Response) > 0 {
				completed = ev.Response // carries the error field for the caller
			} else if ev.Error != nil {
				failedMsg = ev.Error.Message
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(completed) > 0 {
		return completed, nil
	}
	if failedMsg != "" {
		b, _ := json.Marshal(map[string]any{"error": map[string]any{"message": failedMsg}})
		return b, nil
	}
	return nil, fmt.Errorf("stream ended without a response.completed event")
}

// looksLikeCodexModelUnavailable reports whether a lowercased Codex-backend error
// body is the "this model can't be used by this ChatGPT account" rejection. The
// backend returns the same wording whether the model was retired from Codex for
// ChatGPT accounts (e.g. the gpt-5.x / *-codex ids, Oct 2026) or simply isn't in
// the signed-in plan — both are fixed by picking a currently-available model.
// Only consulted for 4xx responses on the /chatgpt mount.
func looksLikeCodexModelUnavailable(low string) bool {
	for _, sig := range []string{
		"model_not_found",
		"not supported when using codex",
		"codex with a chatgpt account",
		"with a chatgpt account",
	} {
		if strings.Contains(low, sig) {
			return true
		}
	}
	return false
}

// chatGPTModelUnavailableNotice is the user-facing Korean explanation surfaced in
// the LLM profile page when a Codex model is rejected for this subscription. It
// names the detected plan and points at a model that works. Kept concise and
// placed first in the error body so it survives downstream truncation.
func chatGPTModelUnavailableNotice(plan, recommended string) string {
	sub := "현재 ChatGPT 구독"
	if plan != "" {
		sub = "현재 ChatGPT 구독(플랜 " + plan + ")"
	}
	rec := ""
	if recommended != "" {
		rec = " 사용 가능한 모델(예: " + recommended + ")을 선택하세요."
	}
	return "Cardinalize 안내: " + sub + "으로는 이 Codex 모델을 사용할 수 없습니다" +
		"(해당 모델이 폐기되었거나 플랜에 포함되지 않음)." + rec +
		" 모델 목록은 LLM 프로필 편집기의 모델 불러오기로 확인할 수 있습니다."
}

// chatGPTStreamRequiredNotice: the Codex backend serves streaming responses only,
// so a profile with streaming disabled fails before any model runs.
const chatGPTStreamRequiredNotice = "Cardinalize 안내: 이 ChatGPT 구독 연결은 스트리밍 전용입니다. LLM 프로필에서 스트리밍을 켜 주세요."

// enrichChatGPTError rewrites the two subscription-specific Codex rejections —
// an unavailable model, and the streaming-only requirement — into clear Korean
// notices, preserving the original error text for debugging. Any other response
// body passes through unchanged.
func (a *App) enrichChatGPTError(status int, body []byte) []byte {
	if status < 400 || status >= 500 {
		return body
	}
	low := strings.ToLower(string(body))
	var notice string
	switch {
	case strings.Contains(low, "stream must be set to true"):
		notice = chatGPTStreamRequiredNotice
	case looksLikeCodexModelUnavailable(low):
		recommended := ""
		if ms := Models()["chatgpt"]; len(ms) > 0 {
			recommended = ms[0]
		}
		notice = chatGPTModelUnavailableNotice(a.chatgpt.planType(), recommended)
	default:
		return body
	}
	orig := strings.TrimSpace(string(body))
	if len([]rune(orig)) > 400 {
		orig = string([]rune(orig)[:400]) + "…"
	}
	out, err := json.Marshal(map[string]any{
		"error": map[string]any{
			"type":    "codex_model_unavailable",
			"code":    "codex_model_unavailable",
			"message": notice + " (원본 오류: " + orig + ")",
		},
	})
	if err != nil {
		return body
	}
	return out
}

// doUpstream sends the request to the upstream backend, retrying on 429 (rate
// limit) and 503 (overloaded) with Retry-After-aware exponential backoff. The body
// is re-sent on each attempt. Returns the final response — which may still be a
// 429/503 once retries are exhausted, so the caller surfaces the real status — or a
// transport error. Honors request-context cancellation during the backoff wait.
func (a *App) doUpstream(ctx context.Context, method, upstream string, headers http.Header, body []byte) (*http.Response, error) {
	const maxAttempts = 4
	for attempt := 1; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, upstream, strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		req.Header = headers
		resp, err := a.client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
			return resp, nil
		}
		if attempt >= maxAttempts {
			return resp, nil // exhausted — let the caller return the 429/503
		}
		wait := retryAfterDelay(resp.Header, attempt)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// retryAfterDelay computes the backoff before the next retry: the server's
// Retry-After header when present (delta-seconds or HTTP-date), otherwise
// exponential backoff (2s, 4s, 8s…), capped at 30s.
func retryAfterDelay(h http.Header, attempt int) time.Duration {
	const maxWait = 30 * time.Second
	if ra := strings.TrimSpace(h.Get("Retry-After")); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			if d := time.Duration(secs) * time.Second; d <= maxWait {
				return d
			}
			return maxWait
		}
		if t, err := http.ParseTime(ra); err == nil {
			if d := time.Until(t); d > 0 {
				if d > maxWait {
					return maxWait
				}
				return d
			}
		}
	}
	if d := time.Duration(1<<uint(attempt)) * time.Second; d <= maxWait {
		return d
	}
	return maxWait
}

// proxyTo forwards the request upstream and streams the response back. A non-nil
// enrich is applied to small (buffered) 4xx/5xx error bodies before they are
// written; successful responses — including SSE streams — always stream through
// untouched.
func (a *App) proxyTo(w http.ResponseWriter, r *http.Request, upstream string, headers http.Header, body []byte, enrich func(status int, body []byte) []byte) {
	resp, err := a.doUpstream(r.Context(), r.Method, upstream, headers, body)
	if err != nil {
		writeGatewayError(w, oerr("upstream_error", err.Error()), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeaders := func() {
		for k, vs := range resp.Header {
			if hopByHop[strings.ToLower(k)] {
				continue
			}
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
	}

	// Error responses are small; buffer so an enricher can rewrite a known
	// rejection. content-length is hop-by-hop above, so Go recomputes it.
	if enrich != nil && resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		raw = enrich(resp.StatusCode, raw)
		copyHeaders()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		return
	}

	copyHeaders()
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			_, _ = w.Write(buf[:n])
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
}

func writeGatewayError(w http.ResponseWriter, err error, status int) {
	code := "error"
	if oe, ok := err.(*OAuthError); ok {
		code = oe.Code
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"type": code, "message": err.Error()}})
}
