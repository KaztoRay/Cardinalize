package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/cardinalize/codereview"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Cardinalize source-code vulnerability review + model-role selection.
//
// The operator picks a DETECTION model and a VERIFICATION model — but NOT by
// typing an endpoint and key: they select from the LLM profiles already
// connected on the LLM page (recommended: a Codex/OpenAI profile for detection,
// a Claude profile for verification). A repo URL or local path is then reviewed:
// detection proposes, verification adversarially confirms. The review is async
// (clone + many model calls take time); the GUI polls the status.

const settingModelRoles = "cardinalize_model_roles"

// codeReviewRoles stores which connected LLM profile drives each role. 0 means
// "unset" and falls back to the active profile at resolve time.
type codeReviewRoles struct {
	DetectionProfileID    int64 `json:"detection_profile_id"`
	VerificationProfileID int64 `json:"verification_profile_id"`
}

// activeProfileID returns the id of the current active (default) LLM profile, or
// 0 when none is set — used as the fallback for an unset role.
func (s *Server) activeProfileID() int64 {
	if s.m == nil || s.m.pg == nil {
		return 0
	}
	if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
		return p.ID
	}
	return 0
}

// validProfileID reports whether a profile with this id exists.
func (s *Server) validProfileID(id int64) bool {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return false
	}
	p, err := s.m.pg.ProfileByID(id)
	return err == nil && p != nil
}

// getCodeReviewRoles loads the stored role→profile mapping, resolving any unset
// or now-deleted profile to the active profile so a review can always run once
// at least one profile is connected.
func (s *Server) getCodeReviewRoles() codeReviewRoles {
	var roles codeReviewRoles
	if raw, ok, err := s.m.pg.GetSetting(settingModelRoles); err == nil && ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &roles)
	}
	active := s.activeProfileID()
	if !s.validProfileID(roles.DetectionProfileID) {
		roles.DetectionProfileID = active
	}
	if !s.validProfileID(roles.VerificationProfileID) {
		roles.VerificationProfileID = active
	}
	return roles
}

func (s *Server) cardinalizeModelsStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"roles":             s.getCodeReviewRoles(),
		"active_profile_id": s.activeProfileID(),
	})
}

func (s *Server) cardinalizeModelsSet(w http.ResponseWriter, r *http.Request) {
	var roles codeReviewRoles
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&roles); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if !s.validProfileID(roles.DetectionProfileID) {
		writeErr(w, 400, "탐지 모델로 연결된 LLM 프로필을 선택해 주세요")
		return
	}
	if !s.validProfileID(roles.VerificationProfileID) {
		writeErr(w, 400, "검증 모델로 연결된 LLM 프로필을 선택해 주세요")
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
	mu        sync.Mutex
	running   bool
	source    string
	ranAt     time.Time
	result    *codereview.ReviewResult
	lastErr   string
	persisted int // findings written into the 취약점 목록 on the last run
}

var codeReview codeReviewState

// profileCompleter runs a single-shot completion against a connected LLM profile,
// reusing the engine's cached provider for that profile (shared rate limiter,
// recorded in LLM records like any other call).
func (s *Server) profileCompleter(id int64) codereview.Completer {
	return func(ctx context.Context, system, user string) (string, error) {
		prov, _, ok := s.providerForProfile(id)
		if !ok {
			return "", fmt.Errorf("선택한 LLM 프로필(#%d)을 사용할 수 없습니다 — 연결 상태와 API 키를 확인해 주세요", id)
		}
		// No Temperature: newer Claude models (Opus 4.6+/5.x) reject `temperature`
		// with a 400, and the ChatGPT-subscription gateway strips it anyway, so the
		// param only ever caused failures here.
		msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
			System:    []string{system},
			Messages:  []llm.Message{llm.UserText(user)},
			MaxTokens: 8192, // full submission reports/PoCs can exceed 4096 → truncated JSON
		})
		if err != nil {
			return "", err
		}
		return msg.Text(), nil
	}
}

func (s *Server) cardinalizeCodeReviewStatus(w http.ResponseWriter, r *http.Request) {
	codeReview.mu.Lock()
	out := map[string]any{"running": codeReview.running, "source": codeReview.source, "ran_at": codeReview.ranAt, "last_error": codeReview.lastErr, "persisted": codeReview.persisted}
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

	roles := s.getCodeReviewRoles()
	if !s.validProfileID(roles.DetectionProfileID) || !s.validProfileID(roles.VerificationProfileID) {
		writeErr(w, 400, "먼저 LLM 프로필을 연결하고 탐지·검증 모델을 선택해 주세요")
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

	detect := s.profileCompleter(roles.DetectionProfileID)
	verify := s.profileCompleter(roles.VerificationProfileID)
	go func(src string) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		res, err := codereview.Review(ctx, src, codereview.Options{
			Detect:       detect,
			Verify:       verify,
			Concurrency:  4,
			Enumerate:    codereview.EnumerateOptions{MaxFiles: 150},
			CloneTimeout: 5 * time.Minute,
		})
		// Source-review vulnerabilities flow into the shared 취약점 목록(findings)
		// just like engine-discovered ones, so the whole engagement reviews them
		// in one place. Done before publishing the result so the status that first
		// shows findings also reports how many were persisted.
		persisted := 0
		if err == nil {
			persisted = s.persistCodeReviewFindings(&res)
		}
		codeReview.mu.Lock()
		codeReview.running = false
		codeReview.ranAt = time.Now().UTC()
		if err != nil {
			codeReview.lastErr = err.Error()
		} else {
			codeReview.result = &res
			codeReview.persisted = persisted
		}
		codeReview.mu.Unlock()
	}(body.Source)

	writeJSON(w, 200, map[string]any{"ok": true})
}

// persistCodeReviewFindings writes each real (non-refuted) source-code finding into
// the standalone findings table so it appears in the 취약점 목록 alongside
// engine-discovered findings. A confirmed finding lands as 'confirmed'; an
// uncertain/unverified one stays 'pending' for an operator to triage. Returns the
// number inserted.
func (s *Server) persistCodeReviewFindings(res *codereview.ReviewResult) int {
	if res == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	n := 0
	for _, f := range res.Findings {
		if f.Status == "refuted" {
			continue // the verifier rejected it as a false positive
		}
		severity := strings.ToLower(strings.TrimSpace(f.Severity))
		switch severity {
		case db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow:
		default:
			severity = db.SeverityMedium
		}
		name := strings.TrimSpace(f.Title)
		if name == "" {
			name = f.VulnClass
		}
		var ev strings.Builder
		fmt.Fprintf(&ev, "소스: %s\n위치: %s:%d\n", res.Source, f.File, f.Line)
		if f.CWE != "" {
			fmt.Fprintf(&ev, "CWE: %s\n", f.CWE)
		}
		fmt.Fprintf(&ev, "검증: %s\n", f.Status)
		if f.Snippet != "" {
			fmt.Fprintf(&ev, "\n```\n%s\n```\n", f.Snippet)
		}
		if f.VerifierNote != "" {
			fmt.Fprintf(&ev, "\n검증 근거: %s\n", f.VerifierNote)
		}
		id, err := s.m.pg.AddFinding(0, 0, f.VulnClass, name, severity, f.Description, ev.String(), "source-review", nil)
		if err != nil {
			continue
		}
		if f.Status == "confirmed" {
			_, _ = s.m.pg.SetFindingStatus(id, db.FindingConfirmed)
		}
		n++
	}
	return n
}
