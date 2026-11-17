// Package agent wires real LLM-driven planner and work agents (on top of the
// agent-core SDK) to the dual SQLite graph. See docs/ARTEX-아키텍처 설계.md
// §4.3 (planner) and §4.4 (work agent).
//
// Provider configuration is read from the environment so the system runs with
// Anthropic, OpenAI-compatible, Amazon Bedrock, or local Ollama endpoints.
// Cloud providers need a key; explicit Ollama configuration can run without one.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/ollamaendpoint"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/transcript"
)

// Config describes the LLM backend resolved from the environment.
type Config struct {
	Format llm.Format
	// ProviderID preserves the UI/environment provider name when multiple
	// backends share the same wire format. Ollama uses OpenAI chat completions;
	// Bedrock's legacy Claude Messages endpoint uses the Anthropic wire format.
	ProviderID   string
	OllamaRemote ollamaendpoint.Options
	BaseURL      string
	APIKey       string
	Model        string
	// Marketplace text endpoints use InvokeModel with a model-specific body.
	// Empty values select the conservative TGI/raw defaults.
	InvokeSchema string
	PromptStyle  string
	// CyberAccessProgram opts an OpenAI Responses profile into an approved
	// cybersecurity access program. Empty leaves the wire request unchanged.
	// Supported values are standard, daybreak_blue, and daybreak_red; the API
	// decides whether the selected model and project may use that program.
	CyberAccessProgram string
	// Proxy routes all LLM requests through the given proxy URL (http/https/socks5,
	// optionally with user:pass@ credentials). Empty means direct — it does NOT
	// fall back to the standard *_PROXY environment variables.
	Proxy string
	// RatePerSecond / RatePerMinute cap the shared request rate across ALL agents
	// using the provider (0 = that window unlimited).
	RatePerSecond float64
	RatePerMinute float64
	// ContextWindowK is the model's context window in K tokens (user-configured),
	// used to size compaction thresholds. 0 = default; see CompactionWindow.
	ContextWindowK int
	// ThinkingType 사고 「스위치」 필드를 독립 제어(thinking.type):
	//   "" = 전송 안 함(기본, 해당 필드를 지원하지 않는 모델과 호환); "disabled" = 명시적 닫기;
	//   "enabled" = 켬. ReasoningEffort와 완전히 분리——일부 API는 thinking 필드가 없음,
	//   강도 파라미터만으로 사고를 활성화할 수 있으므로, 둘은 각각 별도로 설정 가능.
	ThinkingType string
	// ReasoningEffort 사고 「강도」 필드를 독립적으로 제어:
	//   "" = 전송 안 함(기본값); "low"/"medium"/"high"/"xhigh"/"max" = 대응 강도.
	//   OpenAI 최상위로 매핑 reasoning_effort;Anthropic ~로 매핑 output_config.effort.
	ReasoningEffort string
	// Stream 해당 profile 의 스트리밍(SSE) 인터페이스 사용 여부 제어. true(기본)= 스트리밍;false = 참·
	// 비스트리밍(stream:false 전송, 완전한 JSON을 한 번에 가져옴, Provider.Complete 경유). 비스트리밍은 우회 가능
	// 일부 게이트웨이의 형편없는 SSE 구현(빈 프레임, 사고 필드 프레임 손실), 대가는 실행 중 실시간 진행률/실시간을 잃는 것
	// token 카운트. 다음으로 매핑 agentcore.Options.NonStreaming = !Stream.
	Stream bool
	// MaxTokens 단일 응답의 출력 상한(token). 0 = 해당 필드를 보내지 않음, 서버 기본값이 결정
	// (기존 동작). ContextWindowK 와 다름: 후자는 모델 전체 용량으로, 로컬에서 압축 임계값 계산에만 사용됨,
	// 요청에 나타나지 않음;이 값은 요청마다 전송됨. 매핑 agentcore.Options.MaxTokens.
	MaxTokens int
	// MaxTokensField MaxTokens에 어떤 요청 필드명을 쓸지 선택, 다음에만 적용 format=openai 적용됨:
	//   "" = max_tokens(기본값); "max_completion_tokens" = 신규 필드.
	// OpenAI 추론 모델(o 시리즈/GPT-5)은 후자만 인식하며, max_tokens를 받으면 바로 오류를 냄
	// unsupported_parameter;대부분의 호환 게이트웨이는 전자만 인식하므로 자동 추론하지 않고 사용자가 엔드포인트에 맞게 선택하도록 함.
	MaxTokensField string
	// SessionHeaderKey,비어 있지 않을 때, 매 LLM 요청에 커스텀 HTTP 헤더를 붙임, 헤더 이름은 이 값,
	// 헤더 값은 【현재 세션의 session id】(chat 세션=conv-<id>,worker=exp<x>-worker-i<intent>
	// 등, WorkerSessionID 참조). session-id 헤더로 프롬프트 캐시/스티키 라우팅을 하는 일부 게이트웨이용.
	// 비어 있음 = 전송 안 함. 값은 transcript.WithSessionID가 요청 context에 부착, 다음에 의해 RoundTripper
	// 읽어서 채워 넣음, 따라서 동일한 공유 provider도 세션별로 다른 헤더 값을 보낼 수 있음.
	SessionHeaderKey string
	// Retry 해당 설정을 파싱한 재시도 파라미터(profile 오버라이드) → 전역 정책 → 내장 기본값, ~에 의함
	// server 측 파싱). 3계층의 의미는 참조 RetryConfig;제로 값 = 내장 기본값을 그대로 따름.
	Retry RetryConfig
}

// RetryConfig LLM 구성 하나를 따라가는 재시도 파라미터. 각 계층의 「횟수」는 통일된 의미:
// 0 = 내장 기본 횟수 사용;음수 = 해당 계층 재시도 비활성화;>0 = 그 값을 사용. 각 계층의 '간격'」:
// 0 = 해당 계층 본래의 지수 백오프 사용;>0 = 이 고정 간격으로 변경 사용.
type RetryConfig struct {
	// ConnectAttempts/ConnectInterval:SDK 연결 수립 재시도(연결 리셋/타임아웃/429/5xx, 스트림 시작 전),
	// llm.Config.MaxRetries / RetryInterval 로 직접 매핑. 기본 3 회, 0.5s 부터 지수(상한 8s).
	ConnectAttempts int
	ConnectInterval time.Duration
	// EmptyAttempts/EmptyInterval:SDK 빈 응답 재시도(완료되었으나 content block 없음, 다만 openai
	// 포맷), 매핑 llm.Config.EmptyResponseRetries / EmptyResponseInterval.
	// 기본 2회, 동일한 지수 그래디언트.
	EmptyAttempts int
	EmptyInterval time.Duration
	// StreamAttempts/StreamInterval:동일 provider 안전 윈도우 재시도——본 프로젝트가 SDK 위에 보강한 것
	// 한 레이어, 「아직 호출자에게 어떤 출력도 전달하지 않았을」 때만 끊김/과부하/스트림 내 429를 재생. SDK는 이를 볼 수 없음,
	// server/task_llm.go가 소비. 기본 2회, 0.5s부터 지수 증가(상한 4s).
	StreamAttempts int
	StreamInterval time.Duration
}

// compaction window resolution bounds (in K tokens). Below the floor the
// threshold math (window − summary reserve − buffer) would go non-positive and
// compaction would fire every turn; above the cap it would never fire.
const (
	defaultWindowK              = 200  // unset → assume a 200K window (Claude default)
	minWindowK                  = 32   // floor so effectiveWindow stays comfortably positive
	maxWindowK                  = 1000 // cap at 1M tokens (user request)
	defaultOllamaURL            = "http://127.0.0.1:11434/v1"
	defaultOllamaModel          = "qwen3:8b"
	defaultBedrockMaxTokens     = 4096
	defaultMarketplaceMaxTokens = 2048
)

var bedrockEndpointHost = regexp.MustCompile(`^(?:bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com|bedrock-mantle\.[a-z0-9-]+\.api\.aws)$`)

// CompactionWindow returns the model context window in TOKENS for compaction
// thresholds, resolved from the user-configured size (ContextWindowK). 0/unset →
// a 200K default; otherwise clamped to [32K, 1M] so compaction stays effective.
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// compactionConfig builds the agent-core compaction config for a context window
// in tokens. agentcore.NewSession wires the summarizer (same provider) when this
// is set on Options.Compaction.
func compactionConfig(windowTokens int) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	return &compaction.Config{ContextWindow: windowTokens}
}

// FromEnv resolves the LLM provider config:
//
//	ARTEX_LLM_PROVIDER = anthropic|openai|openai-responses|ollama|ollama-remote|bedrock|bedrock-converse (default: inferred from keys)
//	ARTEX_LLM_MODEL    = model id        (default: per provider)
//	ARTEX_LLM_BASE_URL = endpoint        (optional)
//	ARTEX_LLM_PROXY    = proxy URL        (optional; http/https/socks5)
//	ANTHROPIC_API_KEY / OPENAI_API_KEY / BEDROCK_API_KEY = credentials
//	ARTEX_OLLAMA_REMOTE_TOKEN = optional remote gateway token (never inherits cloud keys)
func FromEnv() (Config, bool) {
	prov := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_LLM_PROVIDER")))
	anthKey := os.Getenv("ANTHROPIC_API_KEY")
	oaiKey := os.Getenv("OPENAI_API_KEY")

	if prov == "" {
		switch {
		case anthKey != "":
			prov = "anthropic"
		case oaiKey != "":
			prov = "openai"
		default:
			return Config{}, false
		}
	}

	c := Config{
		ProviderID: prov,
		BaseURL:    os.Getenv("ARTEX_LLM_BASE_URL"),
		Model:      os.Getenv("ARTEX_LLM_MODEL"),
		Proxy:      strings.TrimSpace(os.Getenv("ARTEX_LLM_PROXY")),
		// 기본 스트리밍;ARTEX_LLM_STREAM=false/0/off 명시적으로 끄면 비스트리밍 사용.
		Stream: !isFalsy(os.Getenv("ARTEX_LLM_STREAM")),
	}
	switch prov {
	case "bedrock-converse":
		c.Format = llm.Format("bedrock-converse")
		c.Model = strings.TrimSpace(c.Model)
		c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
		c.MaxTokens = defaultBedrockMaxTokens
		c.APIKey = strings.TrimSpace(os.Getenv("BEDROCK_API_KEY"))
		if c.APIKey == "" {
			c.APIKey = strings.TrimSpace(os.Getenv("AWS_BEARER_TOKEN_BEDROCK"))
		}
	case "bedrock-marketplace":
		c.Format = llm.Format("bedrock-marketplace")
		c.ContextWindowK = minWindowK
		c.Model = strings.TrimSpace(c.Model)
		c.APIKey = strings.TrimSpace(os.Getenv("BEDROCK_API_KEY"))
		if c.APIKey == "" {
			c.APIKey = strings.TrimSpace(os.Getenv("AWS_BEARER_TOKEN_BEDROCK"))
		}
		c.InvokeSchema = strings.TrimSpace(os.Getenv("ARTEX_LLM_INVOKE_SCHEMA"))
		c.PromptStyle = strings.TrimSpace(os.Getenv("ARTEX_LLM_PROMPT_STYLE"))
		c.MaxTokens = defaultMarketplaceMaxTokens
	case "bedrock":
		c.Format = llm.FormatAnthropic
		c.Model = strings.TrimSpace(c.Model)
		c.BaseURL = bedrockBaseURL(c.BaseURL)
		c.MaxTokens = defaultBedrockMaxTokens
		c.APIKey = strings.TrimSpace(os.Getenv("BEDROCK_API_KEY"))
		if c.APIKey == "" {
			c.APIKey = strings.TrimSpace(os.Getenv("AWS_BEARER_TOKEN_BEDROCK"))
		}
	case "orcarouter":
		// Named first-class provider. OpenAI chat-completions wire format; the
		// default endpoint is OrcaRouter's own API origin, and the model list is
		// discovered from that same origin (see OrcaRouterModelsURL).
		c.Format = llm.FormatOpenAI
		c.APIKey = strings.TrimSpace(os.Getenv(OrcaRouterAPIKeyEnv))
		if strings.TrimSpace(c.BaseURL) == "" {
			c.BaseURL = OrcaRouterAPIBase
		}
		c.BaseURL = openAIChatBaseURL(c.BaseURL)
		if strings.TrimSpace(c.Model) == "" {
			c.Model = OrcaRouterDefaultModel
		}
	case "ollama-remote":
		c.Format = llm.FormatOpenAI
		c.ContextWindowK = minWindowK
		c.APIKey = strings.TrimSpace(os.Getenv("ARTEX_OLLAMA_REMOTE_TOKEN"))
		if c.APIKey != "" {
			c.OllamaRemote.AuthMode = "bearer"
		}
		if c.Model == "" {
			c.Model = defaultOllamaModel
		}
		if _, err := ollamaendpoint.NormalizeURL(c.BaseURL); err != nil {
			return Config{}, false
		}
		c.BaseURL, _ = ollamaendpoint.NormalizeURL(c.BaseURL)
	case "ollama":
		c.Format = llm.FormatOpenAI
		c.ContextWindowK = minWindowK
		// A local Ollama server does not require an API key. Never reuse an
		// OpenAI key from the process environment for this backend.
		if strings.TrimSpace(c.BaseURL) == "" {
			c.BaseURL = defaultOllamaURL
		}
		c.BaseURL = openAIChatBaseURL(c.BaseURL)
		if strings.TrimSpace(c.Model) == "" {
			c.Model = defaultOllamaModel
		}
	case "openai":
		c.Format = llm.FormatOpenAI
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	default:
		c.Format = llm.FormatAnthropic
		c.APIKey = anthKey
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	if c.APIKey == "" && !c.IsOllama() {
		return Config{}, false
	}
	if c.IsBedrock() {
		if err := c.validateBedrock(); err != nil {
			return Config{}, false
		}
	}
	if c.IsBedrockMarketplace() {
		if err := c.validateBedrockMarketplace(); err != nil {
			return Config{}, false
		}
	}
	if c.IsBedrockConverse() {
		if err := c.validateBedrockConverse(); err != nil {
			return Config{}, false
		}
	}
	return c, true
}

// ConfigFrom builds a Config from UI-provided strings (provider defaults to
// anthropic; model defaults per provider). Inputs are trimmed and the base URL
// is normalized to the API base the provider expects (the provider appends the
// endpoint path itself), so a full endpoint URL is tolerated.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	c := Config{
		ProviderID: strings.ToLower(strings.TrimSpace(provider)),
		Model:      strings.TrimSpace(model),
		BaseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:     strings.TrimSpace(apiKey),
		Proxy:      strings.TrimSpace(proxy),
		Stream:     true, // 기본 스트리밍;호출자가 profile 별로 오버라이드
	}
	switch c.ProviderID {
	case "bedrock-converse":
		c.Format = llm.Format("bedrock-converse")
		c.MaxTokens = defaultBedrockMaxTokens
	case "bedrock-marketplace":
		c.Format = llm.Format("bedrock-marketplace")
		c.ContextWindowK = minWindowK
		c.MaxTokens = defaultMarketplaceMaxTokens
	case "bedrock":
		c.Format = llm.FormatAnthropic
		c.BaseURL = bedrockBaseURL(c.BaseURL)
		c.MaxTokens = defaultBedrockMaxTokens
	case "orcarouter":
		c.Format = llm.FormatOpenAI
		if c.BaseURL == "" {
			c.BaseURL = OrcaRouterAPIBase
		}
		// provider appends "/chat/completions"; tolerate a full endpoint URL.
		c.BaseURL = openAIChatBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = OrcaRouterDefaultModel
		}
	case "ollama-remote":
		c.Format = llm.FormatOpenAI
		c.ContextWindowK = minWindowK
		if normalized, err := ollamaendpoint.NormalizeURL(c.BaseURL); err == nil {
			c.BaseURL = normalized
		}
		if c.Model == "" {
			c.Model = defaultOllamaModel
		}
	case "ollama":
		c.Format = llm.FormatOpenAI
		c.ContextWindowK = minWindowK
		// Ignore even a supplied key: switching a saved OpenAI profile to
		// Ollama must not send its previous credential to the local server.
		c.APIKey = ""
		if c.BaseURL == "" {
			c.BaseURL = defaultOllamaURL
		}
		c.BaseURL = openAIChatBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = defaultOllamaModel
		}
	case "openai":
		c.Format = llm.FormatOpenAI
		// provider appends "/chat/completions"; tolerate a full endpoint URL.
		c.BaseURL = openAIChatBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		// provider appends "/responses"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/responses"), "/")
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	default:
		c.Format = llm.FormatAnthropic
		// provider appends "/v1/messages".
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/v1/messages"), "/")
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	return c
}

func openAIChatBaseURL(baseURL string) string {
	return strings.TrimRight(strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(baseURL), "/"), "/chat/completions"), "/")
}

// Norma appends /v1/messages to an Anthropic-format base URL. Both Bedrock
// endpoint families expose that path below /anthropic.
func bedrockBaseURL(baseURL string) string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return strings.TrimRight(strings.TrimSuffix(baseURL, "/v1/messages"), "/")
}

func validBedrockClaudeModel(model string) bool {
	if strings.HasPrefix(model, "arn:") {
		parts := strings.SplitN(model, ":", 6)
		if len(parts) != 6 || (parts[1] != "aws" && parts[1] != "aws-us-gov" && parts[1] != "aws-cn") ||
			parts[2] != "bedrock" || parts[3] == "" {
			return false
		}
		resource := strings.SplitN(parts[5], "/", 2)
		if len(resource) != 2 {
			return false
		}
		switch resource[0] {
		case "foundation-model", "inference-profile", "application-inference-profile":
			model = resource[1]
		default:
			return false
		}
	}
	for _, prefix := range []string{"anthropic.", "us.anthropic.", "eu.anthropic.", "apac.anthropic.", "global.anthropic."} {
		if strings.HasPrefix(model, prefix) && len(model) > len(prefix) {
			return !strings.ContainsAny(model, " \t\r\n/?#")
		}
	}
	return false
}

func (c Config) validateBedrock() error {
	if c.Format != llm.FormatAnthropic {
		return fmt.Errorf("llm: Bedrock requires Anthropic Messages format")
	}
	if c.APIKey == "" {
		return fmt.Errorf("llm: Bedrock API key required")
	}
	if !validBedrockClaudeModel(c.Model) {
		return fmt.Errorf("llm: Bedrock requires an explicit Claude model ID or inference-profile ARN")
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" ||
		u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.Path != "/anthropic" ||
		!bedrockEndpointHost.MatchString(strings.ToLower(u.Hostname())) {
		return fmt.Errorf("llm: Bedrock base URL must be an HTTPS AWS Bedrock /anthropic endpoint")
	}
	return nil
}

// isFalsy reports whether an env-var string explicitly requests "off". Empty or
// unrecognized → false (so an unset var keeps the streaming default).
func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// IsOllama identifies both local and remote Ollama protocol behavior.
func (c Config) IsOllama() bool       { return c.ProviderID == "ollama" || c.IsRemoteOllama() }
func (c Config) IsRemoteOllama() bool { return c.ProviderID == ollamaendpoint.Remote }

// IsOrcaRouter reports whether this config uses the named OrcaRouter provider.
// It shares the OpenAI chat wire format but keeps its own identity and origin.
func (c Config) IsOrcaRouter() bool { return c.ProviderID == OrcaRouterProviderID }

// IsBedrock reports whether this config uses the Bedrock Claude Messages API.
func (c Config) IsBedrock() bool { return c.ProviderID == "bedrock" }

// IsBedrockConverse reports whether this config uses Bedrock's model-neutral Converse API.
func (c Config) IsBedrockConverse() bool { return c.ProviderID == "bedrock-converse" }

// IsBedrockMarketplace reports whether this config invokes a Marketplace endpoint.
func (c Config) IsBedrockMarketplace() bool { return c.ProviderID == "bedrock-marketplace" }

// Provider returns the short provider name.
func (c Config) Provider() string {
	if c.IsOllama() {
		return c.ProviderID
	}
	if c.IsOrcaRouter() {
		return OrcaRouterProviderID
	}
	if c.IsBedrock() {
		return "bedrock"
	}
	if c.IsBedrockConverse() {
		return "bedrock-converse"
	}
	if c.IsBedrockMarketplace() {
		return "bedrock-marketplace"
	}
	switch c.Format {
	case llm.FormatOpenAI:
		return "openai"
	case llm.FormatOpenAIResponses:
		return "openai-responses"
	}
	return "anthropic"
}

// NewProvider builds an llm.Provider from the config. When a rate is set, the
// limiter lives on the single provider instance — so planner + all workers +
// main agent (which share this provider) are bounded by one shared rate limit.
func (c Config) NewProvider() (llm.Provider, error) {
	if c.IsRemoteOllama() {
		if err := c.ValidateRemoteOllama(); err != nil {
			return nil, err
		}
		c.BaseURL, _ = ollamaendpoint.NormalizeURL(c.BaseURL)
	}
	if c.IsBedrockConverse() {
		return newBedrockConverseProvider(c)
	}
	if c.IsBedrockMarketplace() {
		return newBedrockMarketplaceProvider(c)
	}
	if c.IsBedrock() {
		if err := c.validateBedrock(); err != nil {
			return nil, err
		}
	}
	cyberProgram := strings.ToLower(strings.TrimSpace(c.CyberAccessProgram))
	if cyberProgram != "" {
		if c.Format != llm.FormatOpenAIResponses || c.IsOllama() {
			return nil, fmt.Errorf("llm: cyber access program is only supported for openai-responses profiles")
		}
		switch cyberProgram {
		case "standard", "daybreak_blue", "daybreak_red":
		default:
			return nil, fmt.Errorf("llm: unsupported cyber access program %q", c.CyberAccessProgram)
		}
	}
	client, err := quotaAwareHTTPClient(c.Proxy, c.SessionHeaderKey, providerTransportOptions{
		stripAuth: c.IsOllama(), bearerToken: c.ollamaBearerToken(), cyberAccessProgram: cyberProgram,
	})
	if err != nil {
		return nil, err
	}
	if c.IsRemoteOllama() {
		client.CheckRedirect = noOllamaRedirect
	}
	lc := llm.Config{
		Format:     c.Format,
		BaseURL:    c.BaseURL,
		APIKey:     c.APIKey,
		Model:      c.Model,
		HTTPClient: client,
	}
	if c.IsOllama() {
		// Norma's OpenAI client may require a non-empty key while building a
		// provider. The transport below removes its placeholder auth header
		// before the request reaches Ollama.
		lc.Format = llm.FormatOpenAI
		lc.APIKey = "ollama"
	}
	// 사고 스위치와 강도 두 필드를 각각 그대로 전달(빈 값 = 해당 필드 전송 안 함). 둘은 분리됨:
	// thinking.type만, effort만, 둘 다, 또는 둘 다 보내지 않을 수 있음.
	lc.ThinkingType = c.ThinkingType
	lc.ReasoningEffort = c.ReasoningEffort
	// 출력 상한의 필드명 선택(비움) = max_tokens 사용). 상한의 「값」은 여기에 없음: 매 라운드마다 ~에 따라
	// agentcore.Options.MaxTokens 로 진행, provider는 그것을 어느 키에 넣을지만 결정.
	lc.MaxTokensField = c.MaxTokensField
	if c.IsOllama() {
		// These are provider-specific request fields; a profile converted from
		// OpenAI may still carry them, but the Ollama chat endpoint does not
		// need them for basic completion and tool calls.
		lc.ThinkingType = ""
		lc.ReasoningEffort = ""
		lc.MaxTokensField = ""
	}
	// 재시도 파라미터는 SDK 와 동일 의미(횟수 0=기본/음수=비활성화, 간격 0=지수 백오프/>0=고정), 그대로 통과 전달.
	lc.MaxRetries = c.Retry.ConnectAttempts
	lc.RetryInterval = c.Retry.ConnectInterval
	lc.EmptyResponseRetries = c.Retry.EmptyAttempts
	lc.EmptyResponseInterval = c.Retry.EmptyInterval
	if c.RatePerSecond > 0 || c.RatePerMinute > 0 {
		lc.RateLimit = &llm.RateLimit{PerSecond: c.RatePerSecond, PerMinute: c.RatePerMinute}
	}
	provider, err := llm.NewProvider(lc)
	if err != nil {
		return provider, err
	}
	if c.IsOllama() {
		provider = newOllamaContextProvider(provider, c, client)
		if c.IsRemoteOllama() {
			provider = newRemoteOllamaProvider(provider, c)
		}
		return provider, nil
	}
	if c.IsBedrock() {
		maxTokens := c.MaxTokens
		if maxTokens <= 0 {
			maxTokens = defaultBedrockMaxTokens
		}
		return bedrockMaxTokensProvider{Provider: provider, maxTokens: maxTokens}, nil
	}
	return provider, nil
}

// Bedrock Messages requires max_tokens. Some direct callers bypass agentcore's
// MaxTokens option, so supply a bounded value on both completion paths.
type bedrockMaxTokensProvider struct {
	llm.Provider
	maxTokens int
}

func (p bedrockMaxTokensProvider) withMaxTokens(req llm.CompletionRequest) llm.CompletionRequest {
	if req.MaxTokens <= 0 {
		req.MaxTokens = p.maxTokens
	}
	return req
}

func (p bedrockMaxTokensProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.Provider.Complete(ctx, p.withMaxTokens(req))
}

func (p bedrockMaxTokensProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return p.Provider.Stream(ctx, p.withMaxTokens(req))
}

// IsQuotaExhaustedMessage deliberately recognizes only explicit balance,
// billing, credit, or quota-exhaustion signals. Generic 429/rate-limit text,
// authentication failures, network errors, and server failures are excluded.
var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	// Authentication/authorization and provider-side 5xx failures never rotate,
	// even when a gateway happens to echo a quota-looking phrase in the body.
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	// Provider APIs frequently describe an ordinary rate limit as "quota
	// exceeded", especially Google-style responses containing a quota metric.
	// These limits recover with time and must stay on the current provider.
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		// ChatGPT/Codex 구독이 사용량 한도 소진 시 반환하는 본문. 이 한도는 분/시간 레이트가
		// 아니라 플랜 사용량 소진이므로 다른 프로필(예: Claude)로 failover 해야 한다.
		"usage_limit_reached", "usage limit has been reached", "usage limit reached",
		// 중국어 LLM 제공자(DeepSeek/Moonshot/Zhipu 등)가 반환하는 과금 에러 본문과
		// 매칭하기 위한 외부 응답 매처이므로 번역하지 않고 원문을 유지한다.
		"余额不足", "额度不足", "额度已用尽", "欠费",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// gRPC RESOURCE_EXHAUSTED is overloaded for both account quota and ordinary
	// request-rate limiting. Preserve it as an explicit exhaustion signal only
	// when the same error does not identify a transient rate limit.
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// quotaAwareTransport preserves Norma's normal retry behavior except for a 429
// whose body explicitly says the account quota/balance is exhausted. Norma's
// retry loop treats every 429 as transient; normalizing only that response to
// 402 lets a task router fail over immediately while retaining the original
// response body for provider-specific classification and audit logs.
type quotaAwareTransport struct {
	base http.RoundTripper
	// stripAuth prevents OpenAI credentials or the internal placeholder from
	// reaching Ollama. Only enabled for an explicit Ollama configuration.
	stripAuth   bool
	bearerToken string
	// sessionHeaderKey, when non-empty, is the HTTP header name each request
	// carries; its value is the session id read from the request context. Empty
	// disables it. See Config.SessionHeaderKey.
	sessionHeaderKey string
	// cyberAccessProgram is injected into Responses API JSON only when explicitly
	// selected by this provider's profile. Empty does not touch the request body.
	cyberAccessProgram string
}

func (t quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.stripAuth || t.bearerToken != "" || t.cyberAccessProgram != "" {
		// Clone before mutating so a shared caller request is left untouched.
		req = req.Clone(req.Context())
	}
	if t.cyberAccessProgram != "" && req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/responses") {
		var err error
		req, err = withCyberAccessProgram(req, t.cyberAccessProgram)
		if err != nil {
			return nil, err
		}
	}
	// Custom session-id header: name is user-configured, value is THIS run's
	// session id (norma stashes it on the context via transcript.WithSessionID).
	// Stable across a session's turns and distinct across sessions — exactly what
	// a session-keyed prompt cache wants. Skipped when no session id is present.
	if t.sessionHeaderKey != "" {
		if sid := transcript.SessionIDFrom(req.Context()); sid != "" {
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	if t.stripAuth {
		req.Header.Del("Authorization")
		req.Header.Del("X-Api-Key")
	}
	if t.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.bearerToken)
	}
	// When LLM recording is on, the Recorder puts a Capture on the context so the
	// raw wire bodies can be persisted. This is the only layer that still sees
	// them: norma builds the request body internally and decodes the SSE response
	// before either reaches the recorder.
	capt := llmrec.CaptureFrom(req.Context())
	capt.SetRequest(requestBodySnapshot(req))

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	// Tee rather than read: a 200 is an SSE stream that must keep streaming. The
	// 429 branch below reads through this wrapper, so its body lands in the
	// capture before being replaced.
	resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)

	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr != nil {
		return resp, nil
	}
	if IsQuotaExhaustedMessage(string(body)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
	}
	return resp, nil
}

// withCyberAccessProgram adds the documented Responses API request field while
// preserving all other JSON fields. Norma constructs requests with GetBody, so
// this transport can read the body without consuming the original or breaking
// retries. It runs before llmrec captures the outgoing wire bytes.
func withCyberAccessProgram(req *http.Request, program string) (*http.Request, error) {
	if req.GetBody == nil {
		return nil, fmt.Errorf("llm: cannot set cyber access program on request without replayable JSON body")
	}
	bodyReader, err := req.GetBody()
	if err != nil {
		return nil, fmt.Errorf("llm: read Responses request body: %w", err)
	}
	raw, readErr := io.ReadAll(bodyReader)
	closeErr := bodyReader.Close()
	if readErr != nil {
		return nil, fmt.Errorf("llm: read Responses request body: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("llm: close Responses request body: %w", closeErr)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("llm: invalid Responses request JSON: %v", err)
	}
	if body == nil {
		return nil, fmt.Errorf("llm: Responses request body must be a JSON object")
	}
	programs := make(map[string]json.RawMessage)
	if existing, ok := body["access_programs"]; ok && !bytes.Equal(bytes.TrimSpace(existing), []byte("null")) {
		if err := json.Unmarshal(existing, &programs); err != nil {
			return nil, fmt.Errorf("llm: invalid Responses access_programs JSON: %v", err)
		}
		if programs == nil {
			return nil, fmt.Errorf("llm: Responses access_programs must be a JSON object")
		}
	}
	programs["cyber"], _ = json.Marshal(program)
	body["access_programs"], err = json.Marshal(programs)
	if err != nil {
		return nil, fmt.Errorf("llm: encode Responses access_programs: %w", err)
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("llm: encode Responses request: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(encoded))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(encoded)), nil }
	req.ContentLength = int64(len(encoded))
	return req, nil
}

// requestBodySnapshot copies an outgoing request body without consuming it.
// norma builds every model request from a *bytes.Reader, so net/http populates
// GetBody and the copy has no effect on what gets sent.
func requestBodySnapshot(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	return string(b)
}

type providerTransportOptions struct {
	stripAuth          bool
	bearerToken        string
	cyberAccessProgram string
}

func quotaAwareHTTPClient(proxy, sessionHeaderKey string, opts ...providerTransportOptions) (*http.Client, error) {
	var option providerTransportOptions
	if len(opts) > 0 {
		option = opts[0]
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		transport.Proxy = nil // 비움=직접 연결, HTTP_PROXY/HTTPS_PROXY 환경 변수로 폴백 안 함
	} else {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("llm: invalid proxy %q: %w", proxy, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
		case "":
			return nil, fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", proxy)
		default:
			return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{Transport: quotaAwareTransport{
		base: transport, stripAuth: option.stripAuth,
		bearerToken:        option.bearerToken,
		sessionHeaderKey:   strings.TrimSpace(sessionHeaderKey),
		cyberAccessProgram: option.cyberAccessProgram,
	}}, nil
}

// logTestConnection prints the raw HTTP status code(s) and response body of a
// connection test to the server log, so "클릭 테스트" leaves a diagnosable trail of
// exactly what the gateway returned — 401 bodies, quota text, empty frames — not
// just the collapsed ok/err the UI shows. Bodies are clipped to keep a chatty
// SSE stream from flooding the log.
func logTestConnection(c Config, capt *llmrec.Capture) {
	attempts := capt.Attempts()
	if len(attempts) == 0 {
		log.Printf("[llm-test] %s / %s @ %s — 어떤 HTTP 요청도 발송 안 함(설정 파싱 또는 연결 수립에서 실패)",
			c.Provider(), c.Model, c.BaseURL)
		return
	}
	for i, a := range attempts {
		log.Printf("[llm-test] %s / %s @ %s — 시도 %d/%d HTTP %d\n응답 본문: %s",
			c.Provider(), c.Model, c.BaseURL, i+1, len(attempts), a.Status, clipBody(a.Body))
	}
}

// clipBody trims a wire body for logging. 4K is plenty to show an error JSON or
// the head of an SSE stream while bounding a runaway response.
func clipBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(비어 있음)"
	}
	const max = 4096
	if len(s) > max {
		return s[:max] + fmt.Sprintf("…(잘림, 총 %d 바이트)", len(s))
	}
	return s
}

// TestConnection makes a minimal real completion to verify the provider/model/
// endpoint/key actually work. Returns the round-trip latency and the model's
// reply text.
func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	prov, err := c.NewProvider()
	if err != nil {
		return 0, "", err
	}
	timeout := 30 * time.Second
	if c.IsOllama() {
		// A local model may need to load its weights on the first request.
		timeout = 90 * time.Second
	}
	if c.IsRemoteOllama() {
		o := c.OllamaRemote.Resolved()
		timeout = time.Duration(o.QueueTimeoutSeconds+o.RequestTimeoutSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// 원시 wire 패킷 캡처: 연결 테스트에서 가장 봐야 할 것은 게이트웨이가 대체 무엇을 반환했는지(상태 코드 + 응답 본문)),
	// norma 가 응답을 StreamEvent 로 디코딩하면 이것들은 사라짐. quotaAwareTransport 는
	// context 에서 이 Capture 를 찾아 매 HTTP 시도의 상태 코드와 ~를 채워 넣음 body.
	ctx, capt := llmrec.NewCapture(ctx)
	defer logTestConnection(c, capt)
	// 연결 테스트는 단발 경로, agentcore 의 세션 루프를 거치지 않으므로 context 에 매다는 사람이 없음
	// session id. SessionHeaderKey가 설정된 엔드포인트에 대해(예: opencode zen이 강제 요구
	// x-opencode-session 헤더, 없으면 바로 400 MissingSessionID), 이는 다음을 유발"대화 정상,
	// 테스트를 클릭했으나 400"의 격차. 여기서 일회성 랜덤 session id를 추가로 걸어, 테스트와 실제 대화가 동일 ...을 거치게 함
	// 하나의 헤더 전송 로직;SessionHeaderKey 를 설정 안 한 엔드포인트는 이를 읽지 않음, 부작용 없음.
	ctx = transcript.WithSessionID(ctx, "conntest-"+transcript.NewSessionID())
	start := time.Now()
	testMaxTokens := 8192
	if c.IsRemoteOllama() && c.MaxTokens > 0 {
		testMaxTokens = c.MaxTokens
	}
	if c.IsBedrockMarketplace() || c.IsBedrockConverse() {
		testMaxTokens = c.MaxTokens
		if testMaxTokens <= 0 {
			if c.IsBedrockConverse() {
				testMaxTokens = defaultBedrockMaxTokens
			} else {
				testMaxTokens = defaultMarketplaceMaxTokens
			}
		}
	}
	// MaxTokens 충분히 줘야 함: 추론 모델(예: deepseek-v4-pro)은 답을 내기 전에 긴 구간을 먼저 생성
	// 사고(실측상 한 문장에 대해 "ping" 도 소모됨 ~2900 token). 32만 주면 모델이 계속 다음에서 멈춤"사고 단계"
	// 곧 출력 상한에 부딪힘(finish=length), 잘림, 연결 테스트는 여전히 통과로 간주(err=nil)그러나 ~로 표시됨
	// "중단됨/length/resume" 엉망임. 예산을 충분히 줘서 OK를 깔끔하게 끝까지 출력하게 함(finish=stop).
	// EscalateMaxTokens false 유지: 잘림으로 인해 쿼터를 올려 재시도하지 않음, resume 루프의 공회전 소모 방지.
	reply, err := agentcore.Run(ctx, agentcore.Options{
		Provider:       prov,
		SystemPrompt:   []string{"당신은 연결 테스트입니다. 두 글자 OK만 바로 출력하면 되며, 생각하지도, 설명하지도, 그 밖의 어떤 것도 하지 마세요."},
		PermissionMode: acperm.ModeBypass,
		MaxTurns:       1,
		MaxTokens:      testMaxTokens,
		NonStreaming:   !c.Stream, // 해당 profile의 실제 송수신 모드로 연결 테스트 수행
	}, "ping")
	lat := time.Since(start)
	if err != nil {
		return lat, "", err
	}
	// err==nil 그것으로 부족함: 요청은 통과했으나 모델이 한 글자도 뱉지 않는 경우가 실제로 존재(사고가 예산을 다 태움,
	// 본문이 보안 정책에 삼켜지고, 호환 계층이 content 를 잃음). 이런 설정은 세션에서는"응답 안 함",
	// 테스트는 성공으로 보고됨——바로 이 항목이 제거하려는 격차. 가시적 본문이 없으면 일괄 실패 판정.
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return lat, "", fmt.Errorf("모델이 응답 내용 없음(요청은 통과했으나 어떤 텍스트도 반환하지 않음)")
	}
	return lat, reply, nil
}
