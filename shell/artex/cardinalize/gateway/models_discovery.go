package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// upstreamModelIDs asks the authenticated provider backend for its real model list,
// so the selectable catalog reflects what the subscription actually offers right now
// (latest models included) rather than a hand-maintained list. Returns an error on
// any failure; the caller then falls back to the configured catalog.
func (a *App) upstreamModelIDs(provider string) ([]string, error) {
	var urls []string
	var headers http.Header
	switch provider {
	case claudeProvider:
		token, err := a.claude.validToken()
		if err != nil {
			return nil, err
		}
		headers = injectClaudeHeaders(http.Header{}, token, a.cfg.Claude)
		urls = []string{a.cfg.Claude.BackendURL + "/v1/models?limit=1000"}
	case "chatgpt":
		token, accountID, err := a.chatgpt.validToken()
		if err != nil {
			return nil, err
		}
		headers = injectChatGPTHeaders(http.Header{}, token, accountID, a.cfg.ChatGPT)
		// The Codex backend path is uncertain across deployments; try the common ones.
		urls = []string{
			a.cfg.ChatGPT.BackendURL + "/models",
			a.cfg.ChatGPT.BackendURL + "/v1/models",
		}
	default:
		return nil, fmt.Errorf("unknown provider %q", provider)
	}

	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header = headers.Clone()
		req.Header.Del("content-type") // GET has no body
		resp, err := a.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
			continue
		}
		if ids := parseModelIDs(b); len(ids) > 0 {
			return ids, nil
		}
		lastErr = fmt.Errorf("empty model list")
	}
	return nil, lastErr
}

// parseModelIDs tolerantly extracts model ids from the common list shapes:
// OpenAI/Anthropic {"data":[{"id":...}]}, a bare [{"id"|"slug"|"model"}...] array,
// {"models":[...]}, or an array of plain strings.
func parseModelIDs(b []byte) []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	idOf := func(m map[string]any) string {
		for _, k := range []string{"id", "slug", "model", "name"} {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	collect := func(arr []any) {
		for _, it := range arr {
			switch v := it.(type) {
			case string:
				add(v)
			case map[string]any:
				add(idOf(v))
			}
		}
	}

	var top any
	if err := json.Unmarshal(b, &top); err != nil {
		return nil
	}
	switch t := top.(type) {
	case []any:
		collect(t)
	case map[string]any:
		for _, k := range []string{"data", "models"} {
			if arr, ok := t[k].([]any); ok {
				collect(arr)
			}
		}
	}
	return out
}
