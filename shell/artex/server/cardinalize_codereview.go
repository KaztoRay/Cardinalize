package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/cardinalize/codereview"
	"github.com/Autumn-27/artex/cardinalize/llm"
)

// Cardinalize source-code vulnerability review + model-role selection.
//
// Operator picks a DETECTION model and a VERIFICATION model (recommended: Codex for
// detection, Claude for verification); a repo URL or local path is then reviewed —
// detection proposes, verification adversarially confirms. The review is async (clone
// + many model calls take time); the GUI polls the status.

const settingModelRoles = "cardinalize_model_roles"

// getModelRoles returns the configured detection/verification models, or the default
// Codex/Claude split through the local gateway.
func (s *Server) getModelRoles() llm.ModelRoles {
	def := llm.DefaultModelRoles(gatewayBaseURL())
	raw, ok, err := s.m.pg.GetSetting(settingModelRoles)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return def
	}
	var roles llm.ModelRoles
	if err := json.Unmarshal([]byte(raw), &roles); err != nil {
		return def
	}
	if !roles.Detection.Valid() {
		roles.Detection = def.Detection
	}
	if !roles.Verification.Valid() {
		roles.Verification = def.Verification
	}
	return roles
}

func (s *Server) cardinalizeModelsStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"roles": s.getModelRoles(), "default": llm.DefaultModelRoles(gatewayBaseURL())})
}

func (s *Server) cardinalizeModelsSet(w http.ResponseWriter, r *http.Request) {
	var roles llm.ModelRoles
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&roles); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if !roles.Detection.Valid() || !roles.Verification.Valid() {
		writeErr(w, 400, "탐지 모델과 검증 모델 모두 format과 model이 필요합니다")
		return
	}
	b, _ := json.Marshal(roles)
	if err := s.m.pg.SetSetting(settingModelRoles, string(b)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "roles": roles})
}

// --- code review (async) ---

type codeReviewState struct {
	mu      sync.Mutex
	running bool
	source  string
	ranAt   time.Time
	result  *codereview.ReviewResult
	lastErr string
}

var codeReview codeReviewState

func completerFor(spec llm.ModelSpec) codereview.Completer {
	return func(ctx context.Context, system, user string) (string, error) {
		return llm.CompleteSpec(ctx, spec, system, user, 0.1, 4096)
	}
}

func (s *Server) cardinalizeCodeReviewStatus(w http.ResponseWriter, r *http.Request) {
	codeReview.mu.Lock()
	out := map[string]any{"running": codeReview.running, "source": codeReview.source, "ran_at": codeReview.ranAt, "last_error": codeReview.lastErr}
	if codeReview.result != nil {
		out["result"] = codeReview.result
	}
	codeReview.mu.Unlock()
	writeJSON(w, 200, out)
}

func (s *Server) cardinalizeCodeReviewRun(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Source string `json:"source"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	body.Source = strings.TrimSpace(body.Source)
	if body.Source == "" {
		writeErr(w, 400, "저장소 URL 또는 로컬 경로(소스)가 필요합니다")
		return
	}

	codeReview.mu.Lock()
	if codeReview.running {
		codeReview.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true, "already_running": true})
		return
	}
	codeReview.running = true
	codeReview.source = body.Source
	codeReview.lastErr = ""
	codeReview.mu.Unlock()

	roles := s.getModelRoles()
	go func(src string) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		res, err := codereview.Review(ctx, src, codereview.Options{
			Detect:       completerFor(roles.Detection),
			Verify:       completerFor(roles.Verification),
			Concurrency:  4,
			Enumerate:    codereview.EnumerateOptions{MaxFiles: 150},
			CloneTimeout: 5 * time.Minute,
		})
		codeReview.mu.Lock()
		codeReview.running = false
		codeReview.ranAt = time.Now().UTC()
		if err != nil {
			codeReview.lastErr = err.Error()
		} else {
			codeReview.result = &res
		}
		codeReview.mu.Unlock()
	}(body.Source)

	writeJSON(w, 200, map[string]any{"ok": true})
}
