package engines

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CyberStrikeServerAPI is the injectable CyberStrike server an adapter depends on.
type CyberStrikeServerAPI interface {
	IsHealthy() bool
	Start() error
	HasProvider() bool
	CreateSession() (string, error)
	Prompt(sessionID, text, providerID, modelID, agent string) (map[string]any, error)
	Messages(sessionID string) ([]map[string]any, error)
}

// CyberStrikeServer manages a headless CyberStrike server process (AGPL-3.0-only, a
// security-focused opencode fork shipping `cyberstrike serve`) and talks to its REST
// API. Starting `serve` needs Bun, a `bun install` under engines/CyberStrike,
// NODE_ENV=production and CYBERSTRIKE_SERVER_PASSWORD; running a prompt additionally
// needs a configured LLM provider.
type CyberStrikeServer struct {
	BaseURL   string
	Port      int
	Hostname  string
	Password  string
	EngineDir string
	Timeout   time.Duration
	proc      *exec.Cmd
	http      *http.Client
}

// NewCyberStrikeServer builds a server manager with defaults (127.0.0.1:4096).
func NewCyberStrikeServer() *CyberStrikeServer {
	host := "127.0.0.1"
	port := 4096
	return &CyberStrikeServer{
		BaseURL:   fmt.Sprintf("http://%s:%d", host, port),
		Port:      port,
		Hostname:  host,
		Password:  os.Getenv("CYBERSTRIKE_SERVER_PASSWORD"),
		EngineDir: filepath.Join(enginesDir(), "CyberStrike"),
		Timeout:   30 * time.Second,
		http:      &http.Client{Timeout: 30 * time.Second},
	}
}

func (s *CyberStrikeServer) get(path string) ([]byte, int, error) {
	resp, err := s.http.Get(s.BaseURL + path)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return buf.Bytes(), resp.StatusCode, nil
}

func (s *CyberStrikeServer) post(path string, body any) ([]byte, int, error) {
	b, _ := json.Marshal(body)
	resp, err := s.http.Post(s.BaseURL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return buf.Bytes(), resp.StatusCode, nil
}

// IsHealthy reports whether /global/health returns healthy.
func (s *CyberStrikeServer) IsHealthy() bool {
	data, code, err := s.get("/global/health")
	if err != nil || code >= 400 {
		return false
	}
	var h struct {
		Healthy bool `json:"healthy"`
	}
	_ = json.Unmarshal(data, &h)
	return h.Healthy
}

// HasProvider reports whether at least one LLM provider is configured.
func (s *CyberStrikeServer) HasProvider() bool {
	data, code, err := s.get("/config/providers")
	if err != nil || code >= 400 {
		return false
	}
	var p struct {
		Providers []any `json:"providers"`
	}
	_ = json.Unmarshal(data, &p)
	return len(p.Providers) > 0
}

// CreateSession creates a session and returns its id.
func (s *CyberStrikeServer) CreateSession() (string, error) {
	data, code, err := s.post("/session", map[string]any{})
	if err != nil {
		return "", err
	}
	if code >= 400 {
		return "", fmt.Errorf("createSession failed: HTTP %d", code)
	}
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	id, _ := m["id"].(string)
	if id == "" {
		return "", fmt.Errorf("createSession returned no id")
	}
	return id, nil
}

// Prompt sends a message to the session (triggers the agent). Needs a real provider.
func (s *CyberStrikeServer) Prompt(sessionID, text, providerID, modelID, agent string) (map[string]any, error) {
	body := map[string]any{
		"model": map[string]string{"providerID": providerID, "modelID": modelID},
		"agent": agent,
		"parts": []map[string]string{{"type": "text", "text": text}},
	}
	data, code, err := s.post("/session/"+sessionID+"/prompt", body)
	if err != nil {
		return nil, err
	}
	if code >= 400 {
		return nil, fmt.Errorf("prompt failed: HTTP %d", code)
	}
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	return m, nil
}

// Messages returns all messages in a session.
func (s *CyberStrikeServer) Messages(sessionID string) ([]map[string]any, error) {
	data, code, err := s.get("/session/" + sessionID + "/message")
	if err != nil {
		return nil, err
	}
	if code >= 400 {
		return nil, fmt.Errorf("messages failed: HTTP %d", code)
	}
	var arr []map[string]any
	_ = json.Unmarshal(data, &arr)
	return arr, nil
}

// Start spawns `cyberstrike serve` and blocks until it reports listening.
func (s *CyberStrikeServer) Start() error {
	if s.Password == "" {
		return fmt.Errorf("CYBERSTRIKE_SERVER_PASSWORD is required to start the server")
	}
	if info, err := os.Stat(s.EngineDir); err != nil || !info.IsDir() {
		return fmt.Errorf("CyberStrike not found at %s (run setup-engines)", s.EngineDir)
	}
	bun, err := exec.LookPath("bun")
	if err != nil {
		return fmt.Errorf("bun not found on PATH; install Bun to run the CyberStrike server")
	}
	cmd := exec.Command(bun, "run", "--cwd", "packages/cyberstrike", "--conditions=browser",
		"src/index.ts", "serve", "--port", fmt.Sprint(s.Port), "--hostname", s.Hostname, "--print-logs")
	cmd.Dir = s.EngineDir
	cmd.Env = append(os.Environ(), "NODE_ENV=production", "CYBERSTRIKE_SERVER_PASSWORD="+s.Password)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	s.proc = cmd
	deadline := time.Now().Add(60 * time.Second)
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		if strings.Contains(sc.Text(), "listening on http") {
			return nil
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return fmt.Errorf("timed out waiting for CyberStrike server to become ready")
}

// Stop terminates the server process if running.
func (s *CyberStrikeServer) Stop() {
	if s.proc != nil && s.proc.Process != nil {
		_ = s.proc.Process.Kill()
		s.proc = nil
	}
}
