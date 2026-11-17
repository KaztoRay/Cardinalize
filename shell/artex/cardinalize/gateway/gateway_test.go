package gateway

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- mock transport ---
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(status int, body map[string]any) *http.Response {
	b, _ := json.Marshal(body)
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(string(b))),
		Header:     http.Header{"Content-Type": {"application/json"}},
	}
}

func jwtWithAccount(account string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload, _ := json.Marshal(map[string]any{"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": account}})
	p := base64.RawURLEncoding.EncodeToString(payload)
	return h + "." + p + ".sig"
}

func jwtWithPlan(account, plan string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload, _ := json.Marshal(map[string]any{"https://api.openai.com/auth": map[string]any{
		"chatgpt_account_id": account, "chatgpt_plan_type": plan,
	}})
	p := base64.RawURLEncoding.EncodeToString(payload)
	return h + "." + p + ".sig"
}

// --- PKCE / redirect ---
func TestGeneratePKCE(t *testing.T) {
	v, c := generatePKCE()
	if strings.ContainsAny(v, "=+/") || strings.ContainsAny(c, "=+/") {
		t.Fatal("PKCE should be url-safe without padding")
	}
	v2, _ := generatePKCE()
	if v == v2 {
		t.Fatal("verifier should be random")
	}
}

func TestParseRedirectInput(t *testing.T) {
	cases := []struct{ in, code, state string }{
		{"abc#xyz", "abc", "xyz"},
		{"https://cb/callback?code=A&state=B", "A", "B"},
		{"code=A&state=B", "A", "B"},
		{"barecode", "barecode", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		code, state := parseRedirectInput(c.in)
		if code != c.code || state != c.state {
			t.Fatalf("parse(%q) = (%q,%q), want (%q,%q)", c.in, code, state, c.code, c.state)
		}
	}
}

// --- token store ---
func TestTokenStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	s := newTokenStore(path)
	if err := s.put("claude", map[string]any{"type": "oauth", "access": "a", "refresh": "r"}); err != nil {
		t.Fatal(err)
	}
	if s.get("claude")["access"] != "a" {
		t.Fatal("roundtrip failed")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("perms = %v, want 0600", info.Mode().Perm())
	}
	_ = s.delete("claude")
	if s.get("claude") != nil {
		t.Fatal("delete failed")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file should be gone after last record removed")
	}
}

// --- Claude OAuth ---
func TestClaudeExchangeAndRefresh(t *testing.T) {
	o := newClaudeOAuth(DefaultClaudeConfig())
	o.store = newTokenStore(filepath.Join(t.TempDir(), "c.json"))
	o.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		if body["grant_type"] == "authorization_code" {
			return jsonResp(200, map[string]any{"access_token": "acc1", "refresh_token": "ref1", "expires_in": 3600, "scope": "user:inference"}), nil
		}
		return jsonResp(200, map[string]any{"access_token": "acc2", "expires_in": 3600}), nil
	})}
	rec, err := o.exchangeCode("the-code", "the-verifier", "st")
	if err != nil {
		t.Fatal(err)
	}
	if rec["access"] != "acc1" || rec["refresh"] != "ref1" {
		t.Fatalf("bad record %v", rec)
	}
	rec["expires_at"] = float64(time.Now().Unix() - 1) // force refresh
	_ = o.saveRecord(rec)
	tok, err := o.validToken()
	if err != nil {
		t.Fatal(err)
	}
	if tok != "acc2" {
		t.Fatalf("token = %q, want acc2", tok)
	}
	if o.readRecord()["refresh"] != "ref1" {
		t.Fatal("non-rotated refresh token should be kept")
	}
}

func TestClaudeTokenHTTPErrorIsOAuthError(t *testing.T) {
	o := newClaudeOAuth(DefaultClaudeConfig())
	o.store = newTokenStore(filepath.Join(t.TempDir(), "c.json"))
	o.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader("bad_verifier")), Header: http.Header{}}, nil
	})}
	_, err := o.exchangeCode("c", "v", "")
	if oe, ok := err.(*OAuthError); !ok || oe.Code != "token_http_error" {
		t.Fatalf("expected token_http_error, got %v", err)
	}
}

// --- ChatGPT OAuth ---
func TestChatGPTExchangeReadsAccountFromJWT(t *testing.T) {
	o := newChatGPTOAuth(DefaultChatGPTConfig())
	o.store = newTokenStore(filepath.Join(t.TempDir(), "g.json"))
	o.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), "grant_type=authorization_code") {
			t.Fatalf("expected form body, got %q", b)
		}
		return jsonResp(200, map[string]any{"access_token": jwtWithAccount("acct-123"), "refresh_token": "ref", "expires_in": 3600}), nil
	})}
	rec, err := o.exchangeCode("code", "verifier")
	if err != nil {
		t.Fatal(err)
	}
	if rec["account_id"] != "acct-123" {
		t.Fatalf("account_id = %v, want acct-123", rec["account_id"])
	}
	_ = o.saveRecord(rec)
	tok, acct, err := o.validToken()
	if err != nil || acct != "acct-123" || tok == "" {
		t.Fatalf("validToken = (%q,%q,%v)", tok, acct, err)
	}
}

func TestChatGPTPlanType(t *testing.T) {
	o := newChatGPTOAuth(DefaultChatGPTConfig())
	o.store = newTokenStore(filepath.Join(t.TempDir(), "g.json"))
	if o.planType() != "" {
		t.Fatal("no record should give empty plan")
	}
	// plan present in the auth claim
	_ = o.saveRecord(map[string]any{
		"type": "oauth", "provider": codexProvider,
		"access": jwtWithPlan("acct-1", "prolite"), "refresh": "r", "account_id": "acct-1",
		"expires_at": float64(time.Now().Unix() + 3600),
	})
	if got := o.planType(); got != "prolite" {
		t.Fatalf("planType = %q, want prolite", got)
	}
	// token without the plan claim → empty (not a crash)
	_ = o.saveRecord(map[string]any{
		"type": "oauth", "provider": codexProvider,
		"access": jwtWithAccount("acct-2"), "refresh": "r", "account_id": "acct-2",
		"expires_at": float64(time.Now().Unix() + 3600),
	})
	if got := o.planType(); got != "" {
		t.Fatalf("planType = %q, want empty when claim absent", got)
	}
}

func TestLooksLikeCodexModelUnavailable(t *testing.T) {
	cases := []struct {
		body string
		want bool
	}{
		{`{"error":{"code":"model_not_found"}}`, true},
		{`{"detail":"the model is not supported when using codex with a chatgpt account"}`, true},
		{`{"error":{"message":"unsupported model with a chatgpt account"}}`, true},
		{`{"error":{"message":"invalid request: temperature too high"}}`, false},
	}
	for _, c := range cases {
		if got := looksLikeCodexModelUnavailable(c.body); got != c.want {
			t.Fatalf("looksLike(%q) = %v, want %v", c.body, got, c.want)
		}
	}
}

func TestEnrichChatGPTError(t *testing.T) {
	a := NewApp(DefaultConfig())
	a.chatgpt.store = newTokenStore(filepath.Join(t.TempDir(), "g.json"))
	_ = a.chatgpt.saveRecord(map[string]any{
		"type": "oauth", "provider": codexProvider,
		"access": jwtWithPlan("acct-1", "prolite"), "refresh": "r", "account_id": "acct-1",
		"expires_at": float64(time.Now().Unix() + 3600),
	})
	// an unavailable-model rejection is rewritten with the plan + a recommended
	// model (the catalog's first chatgpt id), keeping the original error text
	orig := `{"error":{"code":"model_not_found","message":"the model gpt-5.5-codex is not supported when using Codex with a ChatGPT account"}}`
	out := a.enrichChatGPTError(400, []byte(orig))
	m := mustJSON(out)
	msg := m["error"].(map[string]any)["message"].(string)
	recommended := Models()["chatgpt"][0]
	if !strings.Contains(msg, "prolite") || !strings.Contains(msg, recommended) || !strings.Contains(msg, "모델 불러오기") {
		t.Fatalf("enriched message missing plan/recommended model: %q", msg)
	}
	if !strings.Contains(msg, "model_not_found") {
		t.Fatalf("enriched message should keep the original error: %q", msg)
	}
	if m["error"].(map[string]any)["type"] != "codex_model_unavailable" {
		t.Fatalf("enriched error type wrong: %v", m["error"])
	}
	// the streaming-only requirement gets its own guidance
	so := a.enrichChatGPTError(400, []byte(`{"detail":"Stream must be set to true"}`))
	if !strings.Contains(mustJSON(so)["error"].(map[string]any)["message"].(string), "스트리밍") {
		t.Fatalf("stream-required notice missing: %s", so)
	}
	// an unrelated error is left byte-for-byte unchanged
	other := []byte(`{"error":{"message":"temperature too high"}}`)
	if string(a.enrichChatGPTError(400, other)) != string(other) {
		t.Fatal("unrelated error should pass through untouched")
	}
	// server errors (5xx) pass through untouched even if they mention a model
	srv := []byte(`{"error":{"code":"model_not_found"}}`)
	if string(a.enrichChatGPTError(500, srv)) != string(srv) {
		t.Fatal("5xx should pass through untouched")
	}
}

func TestSanitizeResponsesBody(t *testing.T) {
	out := sanitizeResponsesBody([]byte(`{"model":"gpt-6-luna","temperature":0.1,"top_p":0.9,"input":[]}`))
	m := mustJSON(out)
	if _, ok := m["temperature"]; ok {
		t.Fatal("temperature should be stripped")
	}
	if _, ok := m["top_p"]; ok {
		t.Fatal("top_p should be stripped")
	}
	if m["model"] != "gpt-6-luna" {
		t.Fatal("other fields must be kept")
	}
	// no unsupported params → unchanged bytes
	in := []byte(`{"model":"x","input":[]}`)
	if string(sanitizeResponsesBody(in)) != string(in) {
		t.Fatal("body without unsupported params should be unchanged")
	}
	// non-JSON unchanged
	if string(sanitizeResponsesBody([]byte("nope"))) != "nope" {
		t.Fatal("non-json should pass through")
	}
}

func TestForceStreamBody(t *testing.T) {
	// non-streaming body is upgraded to stream:true + store:false
	out, ok := forceStreamBody([]byte(`{"model":"gpt-6-luna","stream":false,"input":[]}`))
	if !ok {
		t.Fatal("non-streaming body should be upgraded")
	}
	m := mustJSON(out)
	if m["stream"] != true || m["store"] != false {
		t.Fatalf("upgraded body wrong: %v", m)
	}
	// absent stream is also upgraded
	if _, ok := forceStreamBody([]byte(`{"model":"x","input":[]}`)); !ok {
		t.Fatal("absent-stream body should be upgraded")
	}
	// already-streaming passes through (ok=false)
	if _, ok := forceStreamBody([]byte(`{"stream":true}`)); ok {
		t.Fatal("already-streaming body should pass through")
	}
	// non-JSON passes through
	if _, ok := forceStreamBody([]byte("not json")); ok {
		t.Fatal("non-json body should pass through")
	}
}

func TestCoalesceResponsesSSE(t *testing.T) {
	// the response.completed event's response object is returned verbatim
	sse := "event: response.created\n" +
		"data: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}\n\n" +
		"event: response.completed\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"OK\"}]}]}}\n\n" +
		"data: [DONE]\n\n"
	out, err := coalesceResponsesSSE(strings.NewReader(sse))
	if err != nil {
		t.Fatal(err)
	}
	m := mustJSON(out)
	if m["status"] != "completed" {
		t.Fatalf("expected completed response object, got %v", m)
	}
	// a failure event surfaces as an error body
	fail := "data: {\"type\":\"response.failed\",\"error\":{\"message\":\"boom\"}}\n\n"
	out, err = coalesceResponsesSSE(strings.NewReader(fail))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "boom") {
		t.Fatalf("failure event should surface the message: %s", out)
	}
	// a stream with no completed event errors
	if _, err := coalesceResponsesSSE(strings.NewReader("data: {\"type\":\"response.in_progress\"}\n\n")); err == nil {
		t.Fatal("stream without completed should error")
	}
}

// --- transforms ---
func TestFilterRequestHeaders(t *testing.T) {
	in := http.Header{"X-Api-Key": {"secret"}, "Authorization": {"Bearer x"}, "Host": {"h"},
		"Anthropic-Version": {"2023-06-01"}, "X-Keep": {"yes"}, "Anthropic-Beta": {"foo"}}
	out := filterRequestHeaders(in)
	if out.Get("X-Api-Key") != "" || out.Get("Authorization") != "" || out.Get("Host") != "" {
		t.Fatal("auth/hop headers should be stripped")
	}
	if out.Get("X-Keep") != "yes" || out.Get("Anthropic-Beta") != "foo" {
		t.Fatal("other headers should be kept")
	}
}

func TestInjectClaudeHeadersMergesBeta(t *testing.T) {
	cfg := DefaultClaudeConfig()
	out := injectClaudeHeaders(http.Header{"Anthropic-Beta": {"client-beta"}}, "TOK", cfg)
	if out.Get("authorization") != "Bearer TOK" {
		t.Fatal("bearer not set")
	}
	betas := out.Get("anthropic-beta")
	if !strings.Contains(betas, cfg.OAuthBeta) || !strings.Contains(betas, "client-beta") {
		t.Fatalf("betas = %q, want both oauth + client", betas)
	}
}

func TestInjectChatGPTHeaders(t *testing.T) {
	cfg := DefaultChatGPTConfig()
	out := injectChatGPTHeaders(http.Header{}, "TOK", "acct-1", cfg)
	if out.Get("authorization") != "Bearer TOK" || out.Get("chatgpt-account-id") != "acct-1" ||
		out.Get("originator") != cfg.Originator || out.Get("openai-beta") != "responses=experimental" {
		t.Fatalf("chatgpt headers wrong: %v", out)
	}
}

func TestRewriteClaudeBody(t *testing.T) {
	cfg := DefaultClaudeConfig()
	// string system → prepend
	out := mustJSON(rewriteClaudeBody([]byte(`{"system":"Be a pentester.","messages":[]}`), cfg))
	if !strings.HasPrefix(out["system"].(string), cfg.ClaudeCodeSystem) || !strings.Contains(out["system"].(string), "Be a pentester.") {
		t.Fatal("string system should be prepended with the identity")
	}
	// missing system → set
	out = mustJSON(rewriteClaudeBody([]byte(`{"messages":[]}`), cfg))
	if out["system"] != cfg.ClaudeCodeSystem {
		t.Fatal("missing system should be set to the identity")
	}
	// list system → prepend block
	out = mustJSON(rewriteClaudeBody([]byte(`{"system":[{"type":"text","text":"custom"}]}`), cfg))
	blocks := out["system"].([]any)
	if blocks[0].(map[string]any)["text"] != cfg.ClaudeCodeSystem {
		t.Fatal("list system should get an identity block prepended")
	}
	// disabled → unchanged
	dis := DefaultClaudeConfig()
	dis.SpoofSystem = false
	if string(rewriteClaudeBody([]byte(`{"messages":[]}`), dis)) != `{"messages":[]}` {
		t.Fatal("disabled spoof should not change the body")
	}
	// non-json → unchanged
	if string(rewriteClaudeBody([]byte("not json"), cfg)) != "not json" {
		t.Fatal("non-json should pass through")
	}
}

func mustJSON(b []byte) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// --- login manager + status ---
func TestLoginManagerClaude(t *testing.T) {
	a := NewApp(DefaultConfig())
	a.claude.store = newTokenStore(filepath.Join(t.TempDir(), "c.json"))
	a.claude.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(200, map[string]any{"access_token": "acc", "refresh_token": "ref", "expires_in": 3600}), nil
	})}
	started := a.logins.start(claudeProvider)
	loginID := started["login_id"].(string)
	state := a.logins.sessions[loginID].state

	if _, err := a.logins.complete(claudeProvider, loginID, "the-code#"+state); err != nil {
		t.Fatal(err)
	}
	if !a.claude.isAuthenticated() {
		t.Fatal("should be authenticated after complete")
	}
	// state mismatch
	s2 := a.logins.start(claudeProvider)
	if _, err := a.logins.complete(claudeProvider, s2["login_id"].(string), "code#WRONG"); err == nil {
		t.Fatal("state mismatch should be rejected")
	}
}

func TestStatusShape(t *testing.T) {
	a := NewApp(DefaultConfig())
	st := a.Status()
	eps := st["endpoints"].(map[string]any)
	if eps["claude"].(map[string]any)["format"] != "anthropic" {
		t.Fatal("claude endpoint format should be anthropic")
	}
	if eps["chatgpt"].(map[string]any)["format"] != "openai-responses" {
		t.Fatal("chatgpt endpoint format should be openai-responses")
	}
	if st["models"] == nil {
		t.Fatal("status should include models")
	}
}
