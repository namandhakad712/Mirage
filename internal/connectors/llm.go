package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/namandhakad712/Mirage/internal/model"
)

// LLM is the post-decision incident analyst, the one connector that
// enforces nothing: after a ban is applied (or revoked), it asks an
// OpenAI-compatible chat-completions endpoint for a short operator-facing
// summary of the incident and logs it. It never influences a decision and
// never sits in the request path (I3) — the service layer calls it on the
// same asynchronous, error-tolerant fan-out as every other connector, so
// any failure is logged and dropped (I1).
//
// Wire contract:
//
//   - POST {base}/chat/completions with Content-Type: application/json
//     and, when the configured api key variable resolves at call time,
//     Authorization: Bearer <key>.
//   - Body: {"model", "temperature": 0, "max_tokens": 300, "messages":
//     [system prompt, enforcement event as JSON]}.
//   - 2xx: {"choices":[{"message":{"content": summary}}]} is logged
//     ("llm analyst summary"); anything else retries per the shared
//     policy and surfaces as an error, exactly like the webhook.
//
// The API key is read from the environment at call time and never stored
// (I11): an operator may inject it after boot, and a missing key skips
// the analysis instead of failing anything (I1). HealthCheck validates the
// configuration only and never sends a completion request — a probe is a
// real request, prompts cost money, and the next real incident exercises
// the same path anyway.
type LLM struct {
	provider  string
	endpoint  string // {base}/chat/completions, resolved at construction
	apiKeyEnv string // name of the variable holding the API key (I11)
	model     string
	site      string
	client    *http.Client
	policy    retryPolicy
}

// llmSystemPrompt is the frozen instruction set sent with every analysis.
// It bounds the reply to what an operator on duty needs and forbids the
// model from claiming actions Mirage never took.
const llmSystemPrompt = "You are the Mirage incident analyst. Mirage is an open-source tripwire layer that scores website requests with eleven deterministic signals and a verdict ladder (tag, decoy_route, throttle, ban). You receive one enforcement event as JSON. Reply with at most 8 lines for the operator on duty: what the attacker was doing (which signals mean what), how confident to be, and what to check next. No preamble, no markdown headers. Never claim actions were taken beyond what the event says. If data is missing, say so in one short line."

// llmMaxTokens caps the reply the endpoint may produce; the operator sees
// a summary, never an essay.
const llmMaxTokens = 300

// llmNoteBound caps the note — the one attacker-derived string the
// enforcement context carries (it embeds the session key) — before it
// reaches a prompt (I7). model.Sanitize applies the cap and strips the
// control characters and angle brackets along the way.
const llmNoteBound = 256

// llmSummaryRunes bounds the summary written to the log: the model's
// output is third-party text, and a log line is not a transcript.
const llmSummaryRunes = 2000

// llmDefaultTimeoutMs bounds each analyst call when the caller passes
// zero; config validation enforces the same default.
const llmDefaultTimeoutMs = 8000

// llmProviderCustom is the provider with no default base URL: base_url
// points it at any OpenAI-compatible endpoint.
const llmProviderCustom = "custom"

// llmProviderBaseURLs maps every supported provider to its default
// OpenAI-compatible base URL. custom is deliberately absent: it has no
// default, and config validation requires base_url for it instead.
var llmProviderBaseURLs = map[string]string{
	"openai":     "https://api.openai.com/v1",
	"anthropic":  "https://api.anthropic.com/v1",
	"gemini":     "https://generativelanguage.googleapis.com/v1beta/openai",
	"groq":       "https://api.groq.com/openai/v1",
	"mistral":    "https://api.mistral.ai/v1",
	"openrouter": "https://openrouter.ai/api/v1",
	"ollama":     "http://127.0.0.1:11434/v1",
}

// llmEvent is the enforcement event as the connector actually receives
// it: the Ban the service layer fans out, plus the site name known at
// construction. It deliberately carries no score or signal list — the
// connector is not handed one, and an invented field would be the model
// guessing from forged evidence.
type llmEvent struct {
	Action      string `json:"action"`
	Ts          string `json:"ts"`
	Site        string `json:"site,omitempty"`
	IP          string `json:"ip"`
	Reason      string `json:"reason"`
	Note        string `json:"note,omitempty"`
	CreatedAtMs int64  `json:"created_at_ms"`
	ExpiresAtMs int64  `json:"expires_at_ms"`
}

// llmChatMessage is one entry of the chat wire format.
type llmChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// llmChatRequest is the POST body: a frozen, deterministic ask —
// temperature 0, a hard token cap, exactly two messages.
type llmChatRequest struct {
	Model       string           `json:"model"`
	Temperature int              `json:"temperature"`
	MaxTokens   int              `json:"max_tokens"`
	Messages    []llmChatMessage `json:"messages"`
}

// llmChatResponse is the subset of the reply Mirage reads.
type llmChatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

// NewLLM builds the incident analyst. provider selects the default base
// URL; baseURL overrides it (required for provider "custom"). apiKeyEnv
// names the environment variable holding the API key — the value is read
// at call time and never stored here (I11). timeoutMs bounds each call;
// zero selects the default. site names the deployment in the event JSON.
func NewLLM(provider, baseURL, apiKeyEnv, model, site string, timeoutMs int) *LLM {
	if timeoutMs <= 0 {
		timeoutMs = llmDefaultTimeoutMs
	}
	base := baseURL
	if base == "" {
		base = llmProviderBaseURLs[provider]
	}
	return &LLM{
		provider:  provider,
		endpoint:  strings.TrimRight(base, "/") + "/chat/completions",
		apiKeyEnv: apiKeyEnv,
		model:     model,
		site:      site,
		client:    &http.Client{Timeout: time.Duration(timeoutMs) * time.Millisecond},
		policy:    defaultRetryPolicy(),
	}
}

// Name identifies the connector in logs and dashboards.
func (l *LLM) Name() string { return "llm" }

// Apply asks for a summary of an applied ban (action "ban"). It is an
// observer: the error contract matches the webhook so the wiring treats
// it identically — log and drop (I1).
func (l *LLM) Apply(ctx context.Context, b Ban) error {
	return l.analyze(ctx, b, "ban")
}

// Revoke asks for a summary of a lifted ban (action "unban").
func (l *LLM) Revoke(ctx context.Context, b Ban) error {
	return l.analyze(ctx, b, "unban")
}

// Reconcile is a no-op: the analyst holds no provider state — each
// analysis is a stateless one-shot POST, and a missed one is not worth
// re-sending (the operator saw the enforcement itself).
func (l *LLM) Reconcile(ctx context.Context, active []Ban, nowMs int64) (int, error) {
	return 0, nil
}

// HealthCheck validates the configuration only (see the type comment for
// why it never sends a completion request).
func (l *LLM) HealthCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := llmProviderBaseURLs[l.provider]; !ok && l.provider != llmProviderCustom {
		return fmt.Errorf("llm: health check: unknown provider %q", l.provider)
	}
	u, err := url.Parse(l.endpoint)
	if err != nil {
		return fmt.Errorf("llm: health check: endpoint URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("llm: health check: endpoint scheme %q is not http or https", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("llm: health check: endpoint has no host")
	}
	if l.model == "" {
		return fmt.Errorf("llm: health check: model is required")
	}
	return nil
}

// analyze builds the event, asks the endpoint and logs the summary.
func (l *LLM) analyze(ctx context.Context, b Ban, action string) error {
	addr, err := parseBanIP(b)
	if err != nil {
		return fmt.Errorf("llm: %s: %w", action, err)
	}
	// The event carries only what the enforcement context actually
	// provides: the Ban plus the site. The note is the attacker-derived
	// string in it, so it is sanitized and bounded before reaching a
	// prompt (I7).
	ev := llmEvent{
		Action:      action,
		Ts:          time.UnixMilli(b.CreatedAtMs).UTC().Format(time.RFC3339),
		Site:        l.site,
		IP:          addr.String(),
		Reason:      b.Reason,
		Note:        model.Sanitize(b.Note, llmNoteBound),
		CreatedAtMs: b.CreatedAtMs,
		ExpiresAtMs: b.ExpiresAtMs,
	}
	eventJSON, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("llm: encode event: %w", err)
	}
	body, err := json.Marshal(llmChatRequest{
		Model:       l.model,
		Temperature: 0,
		MaxTokens:   llmMaxTokens,
		Messages: []llmChatMessage{
			{Role: "system", Content: llmSystemPrompt},
			{Role: "user", Content: string(eventJSON)},
		},
	})
	if err != nil {
		return fmt.Errorf("llm: encode request: %w", err)
	}

	// The key resolves at call time (I11): a missing or empty variable
	// skips the analysis and says so — it must never fail the enforcement
	// lane the connector rides on (I1). Only the variable's NAME travels
	// in the log line, never a value.
	token := ""
	if l.apiKeyEnv != "" {
		token = os.Getenv(l.apiKeyEnv)
		if token == "" {
			slog.Error("llm analyst skipped",
				"action", action,
				"api_key_env", l.apiKeyEnv,
				"detail", "environment variable not set (or empty)")
			return nil
		}
	}

	resp, err := l.policy.do(ctx, func() (*http.Response, error) {
		req, rerr := newRequest(ctx, http.MethodPost, l.endpoint, body, token)
		if rerr != nil {
			return nil, rerr
		}
		return l.client.Do(req)
	})
	if err != nil {
		return fmt.Errorf("llm: %s analysis failed: %w", action, err)
	}
	var cr llmChatResponse
	// decodeJSON bounds the body at the shared limit and closes it; the
	// 300-token reply it carries is orders of magnitude below that bound.
	if err := decodeJSON(resp, &cr); err != nil {
		return fmt.Errorf("llm: %s analysis failed: %w", action, err)
	}
	if len(cr.Choices) == 0 || cr.Choices[0].Message.Content == "" {
		return fmt.Errorf("llm: %s analysis failed: response carried no summary", action)
	}
	slog.Info("llm analyst summary",
		"action", action,
		"reason", b.Reason,
		"summary", truncateRunes(cr.Choices[0].Message.Content, llmSummaryRunes))
	return nil
}

// truncateRunes caps s at max runes (whole runes, never a broken UTF-8
// tail) for log-bound contexts.
func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}
