package server

import (
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Cardinalize subscription gateway proxy.
//
// The Cardinalize OAuth gateway (python -m cardinalize.gateway) runs locally and
// holds the Claude.ai / ChatGPT subscription tokens. It is bound to 127.0.0.1 so
// the tokens never leave the host; the browser reaches its control API through
// this same-origin, JWT-protected reverse proxy instead:
//
//	/api/subscription/<rest>  ->  <gateway>/gateway/<rest>
//
// This forwards status/login/logout/models only. The inference proxy endpoints
// (/claude, /chatgpt) are consumed by the engines directly via an LLM profile's
// BaseURL, not through here.

const defaultGatewayURL = "http://127.0.0.1:8799"

var subscriptionHTTP = &http.Client{Timeout: 30 * time.Second}

func gatewayBaseURL() string {
	if v := strings.TrimRight(os.Getenv("CARDINALIZE_GATEWAY_URL"), "/"); v != "" {
		return v
	}
	return defaultGatewayURL
}

// subscriptionProxy forwards an /api/subscription/* request to the local gateway's
// /gateway/* control API, preserving method, query and body.
func (s *Server) subscriptionProxy(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/subscription/")
	if rest == "" || strings.Contains(rest, "..") {
		writeErr(w, 404, "알 수 없는 구독 엔드포인트입니다")
		return
	}
	target := gatewayBaseURL() + "/gateway/" + rest
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	var body io.Reader
	if r.Body != nil {
		defer r.Body.Close()
		body = r.Body
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		writeErr(w, 500, "게이트웨이 요청을 만들 수 없습니다")
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := subscriptionHTTP.Do(req)
	if err != nil {
		// The gateway process is almost certainly not running.
		writeErr(w, 502, "Cardinalize 게이트웨이에 연결할 수 없습니다. 게이트웨이 프로세스가 실행 중인지 확인해 주세요 (python -m cardinalize.gateway serve).")
		return
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
