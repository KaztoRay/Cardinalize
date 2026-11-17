package gateway

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	tokenTimeout = 30 * time.Second
	expirySkewS  = 300.0
)

// OAuthError carries a short code plus a message.
type OAuthError struct {
	Code string
	Msg  string
}

func (e *OAuthError) Error() string {
	if e.Msg != "" {
		return e.Msg
	}
	return e.Code
}

func oerr(code, msg string) *OAuthError { return &OAuthError{Code: code, Msg: msg} }

func b64url(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// generatePKCE returns (verifier, challenge) for an S256 PKCE exchange.
func generatePKCE() (string, string) {
	b := make([]byte, 64)
	_, _ = rand.Read(b)
	verifier := b64url(b)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, b64url(sum[:])
}

func createState() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// parseRedirectInput extracts (code, state) from a pasted redirect URL, code#state,
// query string, or bare code.
func parseRedirectInput(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", ""
	}
	if u, err := url.Parse(value); err == nil && u.Scheme != "" && u.RawQuery != "" {
		q := u.Query()
		return q.Get("code"), q.Get("state")
	}
	if strings.Contains(value, "#") {
		parts := strings.SplitN(value, "#", 2)
		return parts[0], parts[1]
	}
	if strings.Contains(value, "code=") {
		if q, err := url.ParseQuery(value); err == nil {
			return q.Get("code"), q.Get("state")
		}
	}
	return value, ""
}

func decodeJWTPayload(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	return m
}

func nearExpiry(record map[string]any) bool {
	exp, ok := record["expires_at"].(float64)
	if !ok {
		return true
	}
	return exp-expirySkewS <= float64(time.Now().Unix())
}

func httpClient() *http.Client { return &http.Client{Timeout: tokenTimeout} }

func postForm(client *http.Client, u string, form url.Values) (map[string]any, error) {
	return postBody(client, u, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
}

func postJSON(client *http.Client, u string, body map[string]string) (map[string]any, error) {
	b, _ := json.Marshal(body)
	return postBody(client, u, "application/json", bytes.NewReader(b))
}

func postBody(client *http.Client, u, contentType string, body io.Reader) (map[string]any, error) {
	req, err := http.NewRequest(http.MethodPost, u, body)
	if err != nil {
		return nil, oerr("bad_request", err.Error())
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, oerr("unavailable", err.Error())
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		snippet := string(data)
		if len(snippet) > 300 {
			snippet = snippet[:300]
		}
		return nil, oerr("token_http_error", fmt.Sprintf("HTTP %d: %s", resp.StatusCode, snippet))
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, oerr("bad_response", "token endpoint returned non-JSON")
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// ChatGPT (OpenAI Codex)
// ---------------------------------------------------------------------------

type chatGPTOAuth struct {
	cfg    ChatGPTConfig
	store  *tokenStore
	client *http.Client
}

func newChatGPTOAuth(cfg ChatGPTConfig) *chatGPTOAuth {
	return &chatGPTOAuth{cfg: cfg, store: newTokenStore(cfg.TokenFile), client: httpClient()}
}

const codexProvider = "codex"

func (o *chatGPTOAuth) authorizeURL(challenge, state string) string {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", o.cfg.ClientID)
	q.Set("redirect_uri", o.cfg.RedirectURI())
	q.Set("scope", o.cfg.Scope)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	q.Set("id_token_add_organizations", "true")
	q.Set("codex_cli_simplified_flow", "true")
	q.Set("originator", o.cfg.Originator)
	return o.cfg.AuthorizeURL + "?" + q.Encode()
}

func (o *chatGPTOAuth) exchangeCode(code, verifier string) (map[string]any, error) {
	data, err := postForm(o.client, o.cfg.TokenURL, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {o.cfg.ClientID},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {o.cfg.RedirectURI()},
	})
	if err != nil {
		return nil, err
	}
	return o.record(data, "")
}

func (o *chatGPTOAuth) refresh(refreshToken string) (map[string]any, error) {
	data, err := postForm(o.client, o.cfg.TokenURL, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {o.cfg.ClientID},
		"refresh_token": {refreshToken},
	})
	if err != nil {
		return nil, err
	}
	return o.record(data, refreshToken)
}

func (o *chatGPTOAuth) record(data map[string]any, refreshFallback string) (map[string]any, error) {
	access, _ := data["access_token"].(string)
	refresh, _ := data["refresh_token"].(string)
	if refresh == "" {
		refresh = refreshFallback
	}
	if access == "" {
		return nil, oerr("bad_response", "token response missing access_token")
	}
	if refresh == "" {
		return nil, oerr("bad_response", "token response missing refresh_token")
	}
	accountID := o.accountID(access)
	if accountID == "" {
		if idTok, ok := data["id_token"].(string); ok {
			accountID = o.accountID(idTok)
		}
	}
	if accountID == "" {
		return nil, oerr("no_account_id", "could not read chatgpt_account_id from token")
	}
	ttl := 3600.0
	if e, ok := data["expires_in"].(float64); ok {
		ttl = e
	}
	return map[string]any{
		"type": "oauth", "provider": codexProvider, "access": access, "refresh": refresh,
		"account_id": accountID, "expires_at": float64(time.Now().Unix()) + ttl,
	}, nil
}

func (o *chatGPTOAuth) accountID(token string) string {
	payload := decodeJWTPayload(token)
	if payload == nil {
		return ""
	}
	if auth, ok := payload[o.cfg.AccountClaim].(map[string]any); ok {
		if acc, ok := auth["chatgpt_account_id"].(string); ok && acc != "" {
			return acc
		}
	}
	if orgs, ok := payload["organizations"].([]any); ok && len(orgs) > 0 {
		if org, ok := orgs[0].(map[string]any); ok {
			if oid, ok := org["id"].(string); ok && oid != "" {
				return oid
			}
		}
	}
	return ""
}

// planType returns the ChatGPT subscription plan tag (e.g. "plus", "pro",
// "prolite") read from the current access token's auth claim, or "" if unknown.
// OpenAI gates Codex model access by plan: a plan without Codex entitlement (seen
// as "prolite" on ChatGPT Go) rejects every Codex model id — gpt-6 and the regular
// gpt-5-codex alike — so the gateway reads this to explain the rejection clearly
// instead of surfacing the backend's cryptic model_not_found.
func (o *chatGPTOAuth) planType() string {
	rec := o.readRecord()
	if rec == nil {
		return ""
	}
	access, _ := rec["access"].(string)
	payload := decodeJWTPayload(access)
	if payload == nil {
		return ""
	}
	if auth, ok := payload[o.cfg.AccountClaim].(map[string]any); ok {
		if p, ok := auth["chatgpt_plan_type"].(string); ok && p != "" {
			return p
		}
	}
	if p, ok := payload["chatgpt_plan_type"].(string); ok && p != "" {
		return p
	}
	return ""
}

func (o *chatGPTOAuth) readRecord() map[string]any {
	rec := o.store.get(codexProvider)
	if rec == nil || rec["type"] != "oauth" {
		return nil
	}
	if rec["access"] == nil || rec["refresh"] == nil || rec["account_id"] == nil {
		return nil
	}
	return rec
}

func (o *chatGPTOAuth) saveRecord(rec map[string]any) error { return o.store.put(codexProvider, rec) }
func (o *chatGPTOAuth) logout() error                       { return o.store.delete(codexProvider) }
func (o *chatGPTOAuth) isAuthenticated() bool               { return o.readRecord() != nil }

func (o *chatGPTOAuth) validToken() (string, string, error) {
	rec := o.readRecord()
	if rec == nil {
		return "", "", oerr("not_authenticated", "not signed in to ChatGPT")
	}
	if !nearExpiry(rec) {
		return rec["access"].(string), rec["account_id"].(string), nil
	}
	o.store.refreshLock.Lock()
	defer o.store.refreshLock.Unlock()
	rec = o.readRecord()
	if rec == nil {
		return "", "", oerr("not_authenticated", "not signed in to ChatGPT")
	}
	if !nearExpiry(rec) {
		return rec["access"].(string), rec["account_id"].(string), nil
	}
	refreshed, err := o.refresh(rec["refresh"].(string))
	if err != nil {
		return "", "", err
	}
	if err := o.saveRecord(refreshed); err != nil {
		return "", "", err
	}
	return refreshed["access"].(string), refreshed["account_id"].(string), nil
}

// ---------------------------------------------------------------------------
// Claude (Anthropic / Claude Code)
// ---------------------------------------------------------------------------

type claudeOAuth struct {
	cfg    ClaudeConfig
	store  *tokenStore
	client *http.Client
}

func newClaudeOAuth(cfg ClaudeConfig) *claudeOAuth {
	return &claudeOAuth{cfg: cfg, store: newTokenStore(cfg.TokenFile), client: httpClient()}
}

const claudeProvider = "claude"

func (o *claudeOAuth) authorizeURL(challenge, state string) string {
	q := url.Values{}
	q.Set("code", "true")
	q.Set("client_id", o.cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", o.cfg.RedirectURI)
	q.Set("scope", o.cfg.Scope)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	return o.cfg.AuthorizeURL + "?" + q.Encode()
}

func (o *claudeOAuth) exchangeCode(code, verifier, state string) (map[string]any, error) {
	body := map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     o.cfg.ClientID,
		"code":          code,
		"redirect_uri":  o.cfg.RedirectURI,
		"code_verifier": verifier,
	}
	if state != "" {
		body["state"] = state
	}
	data, err := postJSON(o.client, o.cfg.TokenURL, body)
	if err != nil {
		return nil, err
	}
	return o.record(data, "")
}

func (o *claudeOAuth) refresh(refreshToken string) (map[string]any, error) {
	data, err := postJSON(o.client, o.cfg.TokenURL, map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     o.cfg.ClientID,
		"refresh_token": refreshToken,
	})
	if err != nil {
		return nil, err
	}
	return o.record(data, refreshToken)
}

func (o *claudeOAuth) record(data map[string]any, refreshFallback string) (map[string]any, error) {
	access, _ := data["access_token"].(string)
	refresh, _ := data["refresh_token"].(string)
	if refresh == "" {
		refresh = refreshFallback
	}
	if access == "" {
		return nil, oerr("bad_response", "token response missing access_token")
	}
	if refresh == "" {
		return nil, oerr("bad_response", "token response missing refresh_token")
	}
	ttl := 3600.0
	if e, ok := data["expires_in"].(float64); ok {
		ttl = e
	}
	rec := map[string]any{
		"type": "oauth", "provider": claudeProvider, "access": access, "refresh": refresh,
		"expires_at": float64(time.Now().Unix()) + ttl,
	}
	if scope, ok := data["scope"].(string); ok {
		rec["scope"] = scope
	}
	return rec, nil
}

func (o *claudeOAuth) readRecord() map[string]any {
	rec := o.store.get(claudeProvider)
	if rec == nil || rec["type"] != "oauth" {
		return nil
	}
	if rec["access"] == nil || rec["refresh"] == nil {
		return nil
	}
	return rec
}

func (o *claudeOAuth) saveRecord(rec map[string]any) error { return o.store.put(claudeProvider, rec) }
func (o *claudeOAuth) logout() error                       { return o.store.delete(claudeProvider) }
func (o *claudeOAuth) isAuthenticated() bool               { return o.readRecord() != nil }

func (o *claudeOAuth) validToken() (string, error) {
	rec := o.readRecord()
	if rec == nil {
		return "", oerr("not_authenticated", "not signed in to Claude")
	}
	if !nearExpiry(rec) {
		return rec["access"].(string), nil
	}
	o.store.refreshLock.Lock()
	defer o.store.refreshLock.Unlock()
	rec = o.readRecord()
	if rec == nil {
		return "", oerr("not_authenticated", "not signed in to Claude")
	}
	if !nearExpiry(rec) {
		return rec["access"].(string), nil
	}
	refreshed, err := o.refresh(rec["refresh"].(string))
	if err != nil {
		return "", err
	}
	if err := o.saveRecord(refreshed); err != nil {
		return "", err
	}
	return refreshed["access"].(string), nil
}
