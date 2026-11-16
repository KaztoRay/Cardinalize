package engines

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// pentagiTerminalStatuses are the Flow statuses that end a run.
var pentagiTerminalStatuses = map[string]bool{"finished": true, "failed": true}

// PentagiAPI is the injectable Pentagi backend an adapter depends on; the real
// PentagiClient implements it, tests substitute a stub.
type PentagiAPI interface {
	IsReachable() bool
	CreateFlow(modelProvider, input string) (map[string]any, error)
	GetFlow(flowID string) (map[string]any, error)
	GetTasks(flowID string) ([]map[string]any, error)
}

// PentagiClient talks to a running Pentagi backend (MIT) over its GraphQL + auth
// endpoints. Grounded in vxcontrol/pentagi: GraphQL at /api/v1/graphql, login at
// /api/v1/auth/login returning a JWT. Pentagi runs with a self-signed cert on
// localhost, so TLS verification defaults off for loopback (override PENTAGI_TLS_VERIFY=1).
type PentagiClient struct {
	BaseURL  string
	Token    string
	Email    string
	Password string
	Verify   bool
	Timeout  time.Duration
	http     *http.Client
}

// NewPentagiClient builds a client from env (PENTAGI_URL, PENTAGI_API_TOKEN,
// PENTAGI_EMAIL, PENTAGI_PASSWORD, PENTAGI_TLS_VERIFY).
func NewPentagiClient() *PentagiClient {
	base := os.Getenv("PENTAGI_URL")
	if base == "" {
		base = "https://127.0.0.1:8443"
	}
	base = strings.TrimRight(base, "/")
	return &PentagiClient{
		BaseURL:  base,
		Token:    os.Getenv("PENTAGI_API_TOKEN"),
		Email:    os.Getenv("PENTAGI_EMAIL"),
		Password: os.Getenv("PENTAGI_PASSWORD"),
		Verify:   pentagiDefaultVerify(base),
		Timeout:  60 * time.Second,
	}
}

func pentagiDefaultVerify(baseURL string) bool {
	if os.Getenv("PENTAGI_TLS_VERIFY") == "1" {
		return true
	}
	for _, h := range []string{"127.0.0.1", "localhost", "::1"} {
		if strings.Contains(baseURL, h) {
			return false
		}
	}
	return true
}

func (c *PentagiClient) client() *http.Client {
	if c.http == nil {
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: !c.Verify}} //nolint:gosec
		c.http = &http.Client{Timeout: c.Timeout, Transport: tr}
	}
	return c.http
}

// IsReachable probes the public /api/v1/info endpoint.
func (c *PentagiClient) IsReachable() bool {
	req, err := http.NewRequest(http.MethodGet, c.BaseURL+"/api/v1/info", nil)
	if err != nil {
		return false
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode < 500
}

func (c *PentagiClient) login() (string, error) {
	if c.Token != "" {
		return c.Token, nil
	}
	if c.Email == "" || c.Password == "" {
		return "", fmt.Errorf("pentagi needs credentials: set PENTAGI_API_TOKEN, or PENTAGI_EMAIL + PENTAGI_PASSWORD")
	}
	body, _ := json.Marshal(map[string]string{"email": c.Email, "password": c.Password})
	resp, err := c.client().Post(c.BaseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var data map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&data)
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("pentagi login failed: HTTP %d", resp.StatusCode)
	}
	for _, k := range []string{"token", "access_token", "jwt"} {
		if t, ok := data[k].(string); ok && t != "" {
			c.Token = t
			return t, nil
		}
	}
	return "", fmt.Errorf("pentagi login returned no token")
}

// GraphQL runs a query/mutation and returns the data object.
func (c *PentagiClient) GraphQL(query string, variables map[string]any) (map[string]any, error) {
	token, err := c.login()
	if err != nil {
		return nil, err
	}
	payload, _ := json.Marshal(map[string]any{"query": query, "variables": variables})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		c.BaseURL+"/api/v1/graphql", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Data   map[string]any `json:"data"`
		Errors any            `json:"errors"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("pentagi graphql HTTP %d", resp.StatusCode)
	}
	if body.Errors != nil {
		return nil, fmt.Errorf("pentagi graphql errors: %v", body.Errors)
	}
	return body.Data, nil
}

// CreateFlow starts a new flow and returns {id,title,status}.
func (c *PentagiClient) CreateFlow(modelProvider, input string) (map[string]any, error) {
	q := "mutation($mp:String!,$in:String!){createFlow(modelProvider:$mp,input:$in){id title status}}"
	data, err := c.GraphQL(q, map[string]any{"mp": modelProvider, "in": input})
	if err != nil {
		return nil, err
	}
	return asMap(data["createFlow"]), nil
}

// GetFlow returns {id,title,status} for a flow.
func (c *PentagiClient) GetFlow(flowID string) (map[string]any, error) {
	data, err := c.GraphQL("query($id:ID!){flow(flowId:$id){id title status}}", map[string]any{"id": flowID})
	if err != nil {
		return nil, err
	}
	return asMap(data["flow"]), nil
}

// GetTasks returns the flow's task tree.
func (c *PentagiClient) GetTasks(flowID string) ([]map[string]any, error) {
	q := "query($id:ID!){tasks(flowId:$id){id title status input result subtasks{id status title description result}}}"
	data, err := c.GraphQL(q, map[string]any{"id": flowID})
	if err != nil {
		return nil, err
	}
	return asMapSlice(data["tasks"]), nil
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func asMapSlice(v any) []map[string]any {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, it := range arr {
		if m, ok := it.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
