package gateway

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// Handler returns the gateway's HTTP handler: control endpoints under /gateway and the
// inference proxy mounts /claude and /chatgpt.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /gateway/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.Status()) })
	mux.HandleFunc("GET /gateway/health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.Status()) })
	mux.HandleFunc("GET /gateway/models", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, Models()) })

	// Model discovery on each inference mount: the LLM profile editor's "load
	// models" hits {mount}/v1/models (anthropic) or {mount}/models (openai). We
	// answer with the provider's REAL model list pulled live from the authenticated
	// backend (so the latest models always appear), and fall back to the configured
	// catalog only when the backend can't be reached. Returned in the standard list
	// shape ({"data":[{"id":...}]}).
	for _, m := range []struct{ path, provider string }{
		{a.cfg.ClaudeMount + "/v1/models", claudeProvider},
		{a.cfg.ClaudeMount + "/models", claudeProvider},
		{a.cfg.ChatGPTMount + "/v1/models", "chatgpt"},
		{a.cfg.ChatGPTMount + "/models", "chatgpt"},
	} {
		provider := m.provider
		mux.HandleFunc("GET "+m.path, func(w http.ResponseWriter, r *http.Request) {
			ids, err := a.upstreamModelIDs(provider)
			source := "live"
			if err != nil || len(ids) == 0 {
				ids = Models()[provider] // fallback to the configured catalog
				source = "fallback"
			}
			data := make([]map[string]any, 0, len(ids))
			for _, id := range ids {
				data = append(data, map[string]any{"id": id, "object": "model"})
			}
			w.Header().Set("X-Cardinalize-Models-Source", source)
			writeJSON(w, 200, map[string]any{"object": "list", "data": data})
		})
	}

	mux.HandleFunc("POST /gateway/login/{provider}/start", func(w http.ResponseWriter, r *http.Request) {
		p := r.PathValue("provider")
		if p != claudeProvider && p != "chatgpt" {
			writeJSON(w, 404, errBody("not_found", "unknown provider"))
			return
		}
		writeJSON(w, 200, a.logins.start(p))
	})
	mux.HandleFunc("POST /gateway/login/{provider}/complete", func(w http.ResponseWriter, r *http.Request) {
		p := r.PathValue("provider")
		payload := readPayload(r)
		code := firstNonEmpty(payload["code"], payload["redirect"])
		res, err := a.logins.complete(p, payload["login_id"], code)
		if err != nil {
			writeGatewayError(w, err, 400)
			return
		}
		writeJSON(w, 200, res)
	})
	mux.HandleFunc("POST /gateway/logout/{provider}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("provider") {
		case claudeProvider:
			_ = a.claude.logout()
		case "chatgpt":
			_ = a.chatgpt.logout()
		default:
			writeJSON(w, 404, errBody("not_found", "unknown provider"))
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	// inference proxy mounts (any method/subpath)
	mux.HandleFunc(a.cfg.ClaudeMount+"/", func(w http.ResponseWriter, r *http.Request) {
		a.forwardClaude(w, r, strings.TrimPrefix(r.URL.Path, a.cfg.ClaudeMount))
	})
	mux.HandleFunc(a.cfg.ChatGPTMount+"/", func(w http.ResponseWriter, r *http.Request) {
		a.forwardChatGPT(w, r, strings.TrimPrefix(r.URL.Path, a.cfg.ChatGPTMount))
	})

	return mux
}

// Serve starts the gateway on cfg.Host:cfg.Port (blocking).
func (a *App) Serve() error {
	addr := a.cfg.Host + ":" + strconv.Itoa(a.cfg.Port)
	log.Printf("[gateway] Cardinalize subscription gateway listening on %s", a.cfg.BaseURL())
	return http.ListenAndServe(addr, a.Handler()) //nolint:gosec
}

func readPayload(r *http.Request) map[string]string {
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return map[string]string{}
	}
	out := map[string]string{}
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errBody(code, msg string) map[string]any {
	return map[string]any{"error": map[string]any{"type": code, "message": msg}}
}
