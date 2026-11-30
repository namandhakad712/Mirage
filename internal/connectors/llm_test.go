package connectors

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"log/slog"
)

// slogSink captures slog records for assertions. The suite runs
// sequentially (no t.Parallel anywhere), so swapping the default logger
// is safe; the mutex is kept because a handler may be called from any
// goroutine.
type slogSink struct {
	mu      sync.Mutex
	records []slog.Record
}

func (s *slogSink) Enabled(context.Context, slog.Level) bool { return true }

func (s *slogSink) Handle(_ context.Context, r slog.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, r.Clone())
	return nil
}

func (s *slogSink) WithAttrs(attrs []slog.Attr) slog.Handler { return s }
func (s *slogSink) WithGroup(name string) slog.Handler       { return s }

// install swaps the package default logger for the sink and restores it
// when the test ends.
func (s *slogSink) install(t *testing.T) {
	t.Helper()
	old := slog.Default()
	slog.SetDefault(slog.New(s))
	t.Cleanup(func() { slog.SetDefault(old) })
}

// find returns the first record carrying msg.
func (s *slogSink) find(msg string) (slog.Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.Message == msg {
			return r, true
		}
	}
	return slog.Record{}, false
}

// attrValue returns the value of key on a record.
func attrValue(r slog.Record, key string) (string, bool) {
	var out string
	found := false
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == key {
			out = a.Value.String()
			found = true
		}
		return true
	})
	return out, found
}

// llmTestBan is the shared incident fixture: the shape the service
// layer actually fans out (IP, reason code, note with the session key
// embedded, timestamps).
func llmTestBan() Ban {
	return Ban{
		IP:          "203.0.113.7",
		Reason:      "SIG-104",
		Note:        "verdict=ban score=90 session=sess-key-1",
		CreatedAtMs: 1_000,
		ExpiresAtMs: 61_000,
	}
}

// llmTestServer answers every chat completion with one summary line and
// records what went on the wire.
func llmTestServer(log *reqLog, summary string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.record(r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonString(summary) + `}}]}`))
	}))
}

// jsonString marshals s the way encoding/json would, without repeating
// the encoder in every fixture.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestLLMApplyPostsEventAndLogsSummary(t *testing.T) {
	log := &reqLog{}
	srv := llmTestServer(log, "Scanner hit a honeypot path.\nCheck wp-login lockouts.")
	defer srv.Close()
	sink := &slogSink{}
	sink.install(t)
	t.Setenv("MIRAGE_TEST_LLM_KEY", "sk-test-1234")

	l := NewLLM("custom", srv.URL, "MIRAGE_TEST_LLM_KEY", "test-model", "example.test", 8000)
	p, _ := fastPolicy()
	l.policy = p

	if err := l.Apply(context.Background(), llmTestBan()); err != nil {
		t.Fatalf("apply: %v", err)
	}

	req := log.at(0)
	if req.Method != http.MethodPost || req.Path != "/chat/completions" {
		t.Fatalf("request = %s %s, want POST /chat/completions", req.Method, req.Path)
	}
	if ct := req.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type = %q, want application/json", ct)
	}
	if auth := req.Header.Get("Authorization"); auth != "Bearer sk-test-1234" {
		t.Fatalf("authorization = %q, want the resolved key as a bearer token", auth)
	}

	var cr llmChatRequest
	if err := json.Unmarshal(req.Body, &cr); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	if cr.Model != "test-model" || cr.Temperature != 0 || cr.MaxTokens != llmMaxTokens {
		t.Fatalf("request = model %q temperature %d max_tokens %d, want test-model/0/300", cr.Model, cr.Temperature, cr.MaxTokens)
	}
	if len(cr.Messages) != 2 {
		t.Fatalf("messages = %d, want exactly the system and user pair", len(cr.Messages))
	}
	if cr.Messages[0].Role != "system" || cr.Messages[0].Content != llmSystemPrompt {
		t.Fatalf("system message = %q, want the frozen prompt", cr.Messages[0].Content)
	}
	if cr.Messages[1].Role != "user" {
		t.Fatalf("user message role = %q, want user", cr.Messages[1].Role)
	}
	var ev llmEvent
	if err := json.Unmarshal([]byte(cr.Messages[1].Content), &ev); err != nil {
		t.Fatalf("user content is not the event JSON: %v", err)
	}
	want := llmEvent{
		Action:      "ban",
		Ts:          time.UnixMilli(1_000).UTC().Format(time.RFC3339),
		Site:        "example.test",
		IP:          "203.0.113.7",
		Reason:      "SIG-104",
		Note:        "verdict=ban score=90 session=sess-key-1",
		CreatedAtMs: 1_000,
		ExpiresAtMs: 61_000,
	}
	if ev != want {
		t.Fatalf("event = %+v, want %+v", ev, want)
	}

	rec, ok := sink.find("llm analyst summary")
	if !ok {
		t.Fatal("no \"llm analyst summary\" log record")
	}
	for _, key := range []string{"action", "reason", "summary"} {
		if v, ok := attrValue(rec, key); !ok || v == "" {
			t.Errorf("summary record carries no %s value", key)
		}
	}
	if action, _ := attrValue(rec, "action"); action != "ban" {
		t.Errorf("action = %q, want ban", action)
	}
	if reason, _ := attrValue(rec, "reason"); reason != "SIG-104" {
		t.Errorf("reason = %q, want SIG-104", reason)
	}
	if summary, _ := attrValue(rec, "summary"); summary != "Scanner hit a honeypot path.\nCheck wp-login lockouts." {
		t.Errorf("summary = %q, want the model's reply verbatim", summary)
	}
}

func TestLLMRevokePostsUnbanEvent(t *testing.T) {
	log := &reqLog{}
	srv := llmTestServer(log, "ban lifted")
	defer srv.Close()

	l := NewLLM("custom", srv.URL, "", "test-model", "", 0)
	p, _ := fastPolicy()
	l.policy = p

	if err := l.Revoke(context.Background(), llmTestBan()); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	var cr llmChatRequest
	if err := json.Unmarshal(log.at(0).Body, &cr); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	var ev llmEvent
	if err := json.Unmarshal([]byte(cr.Messages[1].Content), &ev); err != nil {
		t.Fatalf("user content is not the event JSON: %v", err)
	}
	if ev.Action != "unban" {
		t.Fatalf("action = %q, want unban", ev.Action)
	}
	if auth := log.at(0).Header.Get("Authorization"); auth != "" {
		t.Fatalf("authorization = %q, want none without an api key env", auth)
	}
}

func TestLLMNoteSanitizedAndBounded(t *testing.T) {
	log := &reqLog{}
	srv := llmTestServer(log, "ok")
	defer srv.Close()

	l := NewLLM("custom", srv.URL, "", "test-model", "", 0)
	p, _ := fastPolicy()
	l.policy = p

	ban := llmTestBan()
	ban.Note = "line1\nline2\r\n<script>alert(1)</script> " + strings.Repeat("x", 600)
	if err := l.Apply(context.Background(), ban); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var cr llmChatRequest
	if err := json.Unmarshal(log.at(0).Body, &cr); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	var ev llmEvent
	if err := json.Unmarshal([]byte(cr.Messages[1].Content), &ev); err != nil {
		t.Fatalf("user content is not the event JSON: %v", err)
	}
	if strings.ContainsAny(ev.Note, "\n\r<") {
		t.Fatalf("note = %q, want newlines stripped and angle brackets neutralized (I7)", ev.Note)
	}
	if len(ev.Note) > llmNoteBound {
		t.Fatalf("note length = %d, want at most %d", len(ev.Note), llmNoteBound)
	}
}

func TestLLMMissingKeyEnvSkipsFailOpen(t *testing.T) {
	log := &reqLog{}
	srv := llmTestServer(log, "should never be asked")
	defer srv.Close()
	sink := &slogSink{}
	sink.install(t)

	// The variable name is deliberately never set anywhere.
	l := NewLLM("openai", srv.URL, "MIRAGE_TEST_LLM_KEY_UNSET_9F3B", "test-model", "", 0)
	p, _ := fastPolicy()
	l.policy = p

	if err := l.Apply(context.Background(), llmTestBan()); err != nil {
		t.Fatalf("apply with a missing key = %v, want nil (fail-open: the analyst never fails the lane)", err)
	}
	if log.count() != 0 {
		t.Fatalf("requests = %d, want 0 (nothing is sent without a key)", log.count())
	}
	rec, ok := sink.find("llm analyst skipped")
	if !ok {
		t.Fatal("no \"llm analyst skipped\" log record")
	}
	if v, _ := attrValue(rec, "api_key_env"); v != "MIRAGE_TEST_LLM_KEY_UNSET_9F3B" {
		t.Errorf("api_key_env = %q, want the variable NAME", v)
	}
}

func TestLLMRetries5xxThenSucceeds(t *testing.T) {
	var n atomic.Int32
	log := &reqLog{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.record(r)
		if n.Add(1) <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"recovered"}}]}`))
	}))
	defer srv.Close()

	l := NewLLM("custom", srv.URL, "", "test-model", "", 0)
	p, sleeps := fastPolicy()
	l.policy = p

	if err := l.Apply(context.Background(), llmTestBan()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got := n.Load(); got != 3 {
		t.Fatalf("requests = %d, want 3 (two failures then success)", got)
	}
	delays := sleeps.snapshot()
	if len(delays) != 2 || delays[0] != 500*time.Millisecond || delays[1] != 1000*time.Millisecond {
		t.Fatalf("delays = %v, want [500ms 1s]", delays)
	}
}

func TestLLMPermanent4xxFailsWithoutLeakingKey(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	l := NewLLM("custom", srv.URL, "MIRAGE_TEST_LLM_KEY", "test-model", "", 0)
	t.Setenv("MIRAGE_TEST_LLM_KEY", "sk-llm-secret-value")
	p, sleeps := fastPolicy()
	l.policy = p

	err := l.Apply(context.Background(), llmTestBan())
	if err == nil {
		t.Fatal("apply must fail on 400")
	}
	if !strings.Contains(err.Error(), "llm: ban analysis failed: status 400") {
		t.Fatalf("err = %q, want llm: ban analysis failed: status 400", err)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("requests = %d, want 1: 4xx is permanent", got)
	}
	if len(sleeps.snapshot()) != 0 {
		t.Fatal("permanent failure must not sleep")
	}
	// I11: the key must never surface in error text.
	if strings.Contains(err.Error(), "sk-llm-secret-value") {
		t.Fatal("error leaks the api key")
	}
}

func TestLLMParseFailureReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not json at all"))
	}))
	defer srv.Close()

	l := NewLLM("custom", srv.URL, "", "test-model", "", 0)
	p, _ := fastPolicy()
	l.policy = p

	err := l.Apply(context.Background(), llmTestBan())
	if err == nil || !strings.Contains(err.Error(), "llm: ban analysis failed") {
		t.Fatalf("err = %v, want the wrapped parse failure", err)
	}
}

func TestLLMEmptyChoicesReportedAsFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer srv.Close()

	l := NewLLM("custom", srv.URL, "", "test-model", "", 0)
	p, _ := fastPolicy()
	l.policy = p

	err := l.Apply(context.Background(), llmTestBan())
	if err == nil || !strings.Contains(err.Error(), "response carried no summary") {
		t.Fatalf("err = %v, want the no-summary failure", err)
	}
}

func TestLLMTruncatesLongSummaryToLogBound(t *testing.T) {
	log := &reqLog{}
	srv := llmTestServer(log, strings.Repeat("ç", 3000))
	defer srv.Close()
	sink := &slogSink{}
	sink.install(t)

	l := NewLLM("custom", srv.URL, "", "test-model", "", 0)
	p, _ := fastPolicy()
	l.policy = p

	if err := l.Apply(context.Background(), llmTestBan()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	rec, ok := sink.find("llm analyst summary")
	if !ok {
		t.Fatal("no \"llm analyst summary\" log record")
	}
	summary, _ := attrValue(rec, "summary")
	if got := len([]rune(summary)); got != llmSummaryRunes {
		t.Fatalf("summary runes = %d, want exactly the %d-rune bound", got, llmSummaryRunes)
	}
}

func TestLLMHealthCheckValidatesConfigOnly(t *testing.T) {
	tests := []struct {
		name    string
		l       *LLM
		wantErr string // empty means health check must pass
	}{
		{
			// Port 1 is closed: a passing check proves no live
			// completion request is ever sent (prompts cost money).
			name:    "valid config with unreachable endpoint still passes",
			l:       NewLLM("openai", "http://127.0.0.1:1", "", "test-model", "", 0),
			wantErr: "",
		},
		{
			name:    "unknown provider",
			l:       NewLLM("bedrock", "", "", "test-model", "", 0),
			wantErr: "unknown provider",
		},
		{
			// custom with no base_url yields the relative endpoint
			// "/chat/completions": no scheme, no host — invalid config.
			name:    "custom without base_url has no endpoint",
			l:       NewLLM("custom", "", "", "test-model", "", 0),
			wantErr: "not http or https",
		},
		{
			name:    "non-http endpoint scheme",
			l:       NewLLM("custom", "ftp://example.test", "", "test-model", "", 0),
			wantErr: "not http or https",
		},
		{
			name:    "model required",
			l:       NewLLM("openai", "", "", "", "", 0),
			wantErr: "model is required",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.l.HealthCheck(context.Background())
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("health check = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("health check = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestLLMProviderDefaultEndpoints(t *testing.T) {
	tests := []struct {
		provider string
		endpoint string
	}{
		{"openai", "https://api.openai.com/v1/chat/completions"},
		{"anthropic", "https://api.anthropic.com/v1/chat/completions"},
		{"gemini", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"},
		{"groq", "https://api.groq.com/openai/v1/chat/completions"},
		{"mistral", "https://api.mistral.ai/v1/chat/completions"},
		{"openrouter", "https://openrouter.ai/api/v1/chat/completions"},
		{"ollama", "http://127.0.0.1:11434/v1/chat/completions"},
	}
	for _, tt := range tests {
		t.Run(tt.provider, func(t *testing.T) {
			l := NewLLM(tt.provider, "", "", "m", "", 0)
			if l.endpoint != tt.endpoint {
				t.Errorf("endpoint = %q, want %q", l.endpoint, tt.endpoint)
			}
		})
	}

	// An explicit base_url overrides the provider default; a trailing
	// slash never doubles up.
	override := NewLLM("openai", "http://127.0.0.1:9999/v1/", "", "m", "", 0)
	if override.endpoint != "http://127.0.0.1:9999/v1/chat/completions" {
		t.Errorf("endpoint = %q, want the override", override.endpoint)
	}
}

func TestLLMNameAndReconcile(t *testing.T) {
	l := NewLLM("openai", "", "", "m", "", 0)
	if l.Name() != "llm" {
		t.Fatalf("name = %q, want llm", l.Name())
	}
	removed, err := l.Reconcile(context.Background(), nil, 0)
	if removed != 0 || err != nil {
		t.Fatalf("reconcile = %d, %v, want the documented no-op", removed, err)
	}
}
