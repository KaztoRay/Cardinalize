// Package gateway is Cardinalize's subscription-OAuth LLM gateway: a local,
// header-injecting reverse proxy that lets the engines run inference on a Claude.ai or
// ChatGPT *subscription* (browser OAuth) instead of a metered API key, with no
// wire-format translation — only auth injection.
//
// Go port of the Python cardinalize.gateway, hosted in-process by the ARTEX binary.
//
// Every provider endpoint and client id is env-overridable because the subscription-
// login constants are UNOFFICIAL: ChatGPT uses OpenAI's own Codex CLI OAuth client
// (mirrored from strix) and Claude uses Claude Code's reverse-engineered public client.
// Neither is a supported integration, and automating a consumer subscription may
// violate each vendor's terms of service; the user opts into this knowingly.
package gateway

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func home() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return h
}

// ChatGPTConfig holds the ChatGPT (OpenAI Codex) OAuth + backend constants, mirrored
// from strix.config.codex. The token file is shared with strix so one sign-in serves
// both strix-native runs and the gateway.
type ChatGPTConfig struct {
	ClientID     string
	AuthorizeURL string
	TokenURL     string
	CallbackHost string
	CallbackPort int
	CallbackPath string
	Scope        string
	BackendURL   string
	Originator   string
	TokenFile    string
	AccountClaim string
}

// DefaultChatGPTConfig builds the ChatGPT config from env (CARDINALIZE_CHATGPT_*).
func DefaultChatGPTConfig() ChatGPTConfig {
	return ChatGPTConfig{
		ClientID:     env("CARDINALIZE_CHATGPT_CLIENT_ID", "app_EMoamEEZ73f0CkXaXp7hrann"),
		AuthorizeURL: env("CARDINALIZE_CHATGPT_AUTHORIZE_URL", "https://auth.openai.com/oauth/authorize"),
		TokenURL:     env("CARDINALIZE_CHATGPT_TOKEN_URL", "https://auth.openai.com/oauth/token"),
		CallbackHost: "localhost",
		CallbackPort: envInt("CARDINALIZE_CHATGPT_CALLBACK_PORT", 1455),
		CallbackPath: "/auth/callback",
		Scope:        "openid profile email offline_access",
		BackendURL:   env("CARDINALIZE_CHATGPT_BACKEND_URL", "https://chatgpt.com/backend-api/codex"),
		Originator:   "codex_cli_rs",
		TokenFile:    env("CARDINALIZE_CHATGPT_TOKEN_FILE", filepath.Join(home(), ".strix", "subscription-auth.json")),
		AccountClaim: "https://api.openai.com/auth",
	}
}

// RedirectURI is the loopback callback the ChatGPT flow registers.
func (c ChatGPTConfig) RedirectURI() string {
	return "http://" + c.CallbackHost + ":" + strconv.Itoa(c.CallbackPort) + c.CallbackPath
}

// ClaudeConfig holds the Claude (Anthropic / Claude Code) OAuth + backend constants,
// from community reverse-engineering of the Claude Code CLI (verify against the current
// CLI before relying on them). The default redirect is Anthropic's hosted callback, so
// the Claude login is a manual-paste flow.
type ClaudeConfig struct {
	ClientID         string
	AuthorizeURL     string
	TokenURL         string
	RedirectURI      string
	Scope            string
	BackendURL       string
	OAuthBeta        string
	AnthropicVersion string
	TokenFile        string
	ClaudeCodeSystem string
	SpoofSystem      bool
}

// DefaultClaudeConfig builds the Claude config from env (CARDINALIZE_CLAUDE_*).
func DefaultClaudeConfig() ClaudeConfig {
	return ClaudeConfig{
		ClientID:         env("CARDINALIZE_CLAUDE_CLIENT_ID", "9d1c250a-e61b-44d9-88ed-5944d1962f5e"),
		AuthorizeURL:     env("CARDINALIZE_CLAUDE_AUTHORIZE_URL", "https://claude.ai/oauth/authorize"),
		TokenURL:         env("CARDINALIZE_CLAUDE_TOKEN_URL", "https://platform.claude.com/v1/oauth/token"),
		RedirectURI:      env("CARDINALIZE_CLAUDE_REDIRECT_URI", "https://platform.claude.com/oauth/code/callback"),
		Scope:            env("CARDINALIZE_CLAUDE_SCOPE", "org:create_api_key user:profile user:inference"),
		BackendURL:       env("CARDINALIZE_CLAUDE_BACKEND_URL", "https://api.anthropic.com"),
		OAuthBeta:        env("CARDINALIZE_CLAUDE_OAUTH_BETA", "oauth-2025-04-20"),
		AnthropicVersion: "2023-06-01",
		TokenFile:        env("CARDINALIZE_CLAUDE_TOKEN_FILE", filepath.Join(home(), ".cardinalize", "subscription-auth.json")),
		ClaudeCodeSystem: "You are Claude Code, Anthropic's official CLI for Claude.",
		SpoofSystem:      env("CARDINALIZE_CLAUDE_OAUTH_SPOOF_SYSTEM", "1") != "0",
	}
}

// Config is the whole gateway configuration.
type Config struct {
	Host         string
	Port         int
	ClaudeMount  string
	ChatGPTMount string
	TimeoutS     int
	ChatGPT      ChatGPTConfig
	Claude       ClaudeConfig
}

// DefaultConfig builds the gateway config from env (CARDINALIZE_GATEWAY_*).
func DefaultConfig() Config {
	return Config{
		Host:         env("CARDINALIZE_GATEWAY_HOST", "127.0.0.1"),
		Port:         envInt("CARDINALIZE_GATEWAY_PORT", 8799),
		ClaudeMount:  "/claude",
		ChatGPTMount: "/chatgpt",
		TimeoutS:     envInt("CARDINALIZE_GATEWAY_TIMEOUT", 600),
		ChatGPT:      DefaultChatGPTConfig(),
		Claude:       DefaultClaudeConfig(),
	}
}

// BaseURL is the gateway's own origin.
func (c Config) BaseURL() string { return "http://" + c.Host + ":" + strconv.Itoa(c.Port) }

// ClaudeBaseURL is what an engine sets as its Anthropic BaseURL.
func (c Config) ClaudeBaseURL() string { return c.BaseURL() + c.ClaudeMount }

// ChatGPTBaseURL is what an engine sets as its OpenAI-Responses BaseURL.
func (c Config) ChatGPTBaseURL() string { return c.BaseURL() + c.ChatGPTMount }

// Models returns the selectable models per provider (env-overridable comma lists).
func Models() map[string][]string {
	split := func(s string) []string {
		var out []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	// Full selectable catalog per provider. The operator picks any of these in the
	// LLM profile editor; the lists stay env-overridable for new releases.
	return map[string][]string{
		"claude": split(env("CARDINALIZE_CLAUDE_MODELS",
			"claude-opus-5-5,claude-opus-5,claude-opus-4-8,"+
				"claude-sonnet-5-5,claude-sonnet-5,claude-sonnet-4-6,"+
				"claude-haiku-5-5,claude-haiku-4-5,"+
				"claude-fable-5-2")),
		// ChatGPT-subscription (Codex backend) models currently usable via a
		// consumer sign-in. The gpt-5.x / *-codex ids were retired from Codex for
		// ChatGPT accounts (Oct 2026) and now return "model is not supported when
		// using Codex with a ChatGPT account"; the gpt-6 "luna"/"sol" line replaces
		// them. gpt-6-luna is the model the ChatGPT Go ("prolite") plan is steered
		// to. Verified working through the live gateway. Env-overridable for new
		// releases / other plans.
		"chatgpt": split(env("CARDINALIZE_CHATGPT_MODELS",
			"gpt-6-luna,gpt-6-sol,gpt-6.1-sol")),
	}
}
