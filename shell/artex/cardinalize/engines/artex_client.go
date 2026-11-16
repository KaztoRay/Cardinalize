package engines

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ArtexAPI is the injectable ARTEX backend an adapter depends on; the real
// ArtexClient implements it, tests substitute a stub.
type ArtexAPI interface {
	IsReachable() bool
	CreateTask(description, goal, name string) (map[string]any, error)
	GetTask(taskID string) (map[string]any, error)
	AddScope(taskID, host, kind string) error
	Control(taskID, action string) error
	ListFindings(taskID string) ([]map[string]any, error)
	GetFindingDefense(findingID string) map[string]any
}

// ArtexClient talks to a running ARTEX REST API (AGPL-3.0 + usage restrictions:
// AUTHORIZED targets and DEFENSIVE/RESEARCH purposes only). Grounded in
// KaztoRay/artex-ko-plus: JWT auth at /api/auth/login, tasks under /api/tasks,
// findings under /api/exploration/findings. ARTEX is single-user; the operator login
// defaults to "CARDINAL" (override ARTEX_USERNAME).
type ArtexClient struct {
	BaseURL  string
	Token    string
	Username string
	Password string
	Timeout  time.Duration
	http     *http.Client
}

// NewArtexClient builds a client from env (ARTEX_API_URL, ARTEX_TOKEN,
// ARTEX_USERNAME, ARTEX_PASSWORD).
func NewArtexClient() *ArtexClient {
	base := os.Getenv("ARTEX_API_URL")
	if base == "" {
		base = "http://127.0.0.1:8787"
	}
	username := os.Getenv("ARTEX_USERNAME")
	if username == "" {
		username = "CARDINAL"
	}
	return &ArtexClient{
		BaseURL:  strings.TrimRight(base, "/"),
		Token:    os.Getenv("ARTEX_TOKEN"),
		Username: username,
		Password: os.Getenv("ARTEX_PASSWORD"),
		Timeout:  60 * time.Second,
	}
}

func (c *ArtexClient) client() *http.Client {
	if c.http == nil {
		c.http = &http.Client{Timeout: c.Timeout}
	}
	return c.http
}

func (c *ArtexClient) do(method, path string, body any, auth bool) ([]byte, int, error) {
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, reader)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth {
		token, err := c.login()
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return data, resp.StatusCode, nil
}

// IsReachable probes /api/auth/status.
func (c *ArtexClient) IsReachable() bool {
	_, code, err := c.do(http.MethodGet, "/api/auth/status", nil, false)
	return err == nil && code < 500
}

func (c *ArtexClient) login() (string, error) {
	if c.Token != "" {
		return c.Token, nil
	}
	if c.Password == "" {
		return "", fmt.Errorf("ARTEX needs a credential: set ARTEX_TOKEN, or ARTEX_PASSWORD (+ optional ARTEX_USERNAME)")
	}
	data, code, err := c.do(http.MethodPost, "/api/auth/login",
		map[string]string{"username": c.Username, "password": c.Password}, false)
	if err != nil {
		return "", err
	}
	if code >= 400 {
		return "", fmt.Errorf("ARTEX login failed: HTTP %d", code)
	}
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	for _, k := range []string{"token", "access_token", "jwt"} {
		if t, ok := m[k].(string); ok && t != "" {
			c.Token = t
			return t, nil
		}
	}
	return "", fmt.Errorf("ARTEX login returned no token")
}

// CreateTask creates a task and returns the task object.
func (c *ArtexClient) CreateTask(description, goal, name string) (map[string]any, error) {
	data, code, err := c.do(http.MethodPost, "/api/tasks",
		map[string]string{"description": description, "goal": goal, "name": name}, true)
	if err != nil {
		return nil, err
	}
	if code >= 400 {
		return nil, fmt.Errorf("createTask failed: HTTP %d", code)
	}
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	return m, nil
}

// GetTask fetches one task.
func (c *ArtexClient) GetTask(taskID string) (map[string]any, error) {
	data, code, err := c.do(http.MethodGet, "/api/tasks/"+url.PathEscape(taskID), nil, true)
	if err != nil {
		return nil, err
	}
	if code >= 400 {
		return nil, fmt.Errorf("getTask failed: HTTP %d", code)
	}
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	return m, nil
}

// AddScope pins a host into the task's scope (kind allow|deny).
func (c *ArtexClient) AddScope(taskID, host, kind string) error {
	_, code, err := c.do(http.MethodPost, "/api/tasks/"+url.PathEscape(taskID)+"/scope",
		map[string]string{"host": host, "kind": kind}, true)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("addScope failed: HTTP %d", code)
	}
	return nil
}

// Control starts/stops/pauses the planner.
func (c *ArtexClient) Control(taskID, action string) error {
	_, code, err := c.do(http.MethodPost, "/api/tasks/"+url.PathEscape(taskID)+"/control",
		map[string]string{"action": action}, true)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("control(%s) failed: HTTP %d", action, code)
	}
	return nil
}

// ListFindings returns the exploration-graph findings for a task.
func (c *ArtexClient) ListFindings(taskID string) ([]map[string]any, error) {
	path := "/api/exploration/findings"
	if taskID != "" {
		path += "?task_id=" + url.QueryEscape(taskID)
	}
	data, code, err := c.do(http.MethodGet, path, nil, true)
	if err != nil {
		return nil, err
	}
	if code >= 400 {
		return nil, fmt.Errorf("listFindings failed: HTTP %d", code)
	}
	var arr []map[string]any
	if err := json.Unmarshal(data, &arr); err == nil {
		return arr, nil
	}
	var wrap map[string]any
	if err := json.Unmarshal(data, &wrap); err == nil {
		for _, k := range []string{"items", "findings", "data"} {
			if s := asMapSlice(wrap[k]); s != nil {
				return s, nil
			}
		}
	}
	return nil, nil
}

// GetFindingDefense returns Sigma/Suricata/ATT&CK defensive artifacts for a finding
// (best-effort; empty on any error).
func (c *ArtexClient) GetFindingDefense(findingID string) map[string]any {
	data, code, err := c.do(http.MethodGet,
		"/api/exploration/findings/"+url.PathEscape(findingID)+"/defense", nil, true)
	if err != nil || code >= 400 {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	return m
}
