package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/namandhakad712/Mirage/internal/config"
	"github.com/namandhakad712/Mirage/internal/connectors"
)

// TestLLMConnectorNeverFiresOnTheRequestPath is the CI assert behind the
// documented promise: the LLM analyst runs after enforcement events
// only — never per request, never in the decide path (I3), advisory
// only. A real connectors.LLM (not a double) is wired into the service
// against a counting mock endpoint, and two sequences run:
//
//  1. clean traffic (20 requests, all observe): the mock must receive
//     ZERO calls — no request to the edge can trigger an LLM call;
//  2. the ban-grade ladder (decoy -> throttle -> ban): exactly ONE call,
//     after the ban — the two earlier requests in the same session,
//     though they produced verdicts and a decoy, triggered nothing.
//
// The count, not the timing, is the assert: Apply fires from the
// post-ban fan-out goroutine (service.go), so any call here proves a
// ban happened first, and no call proves none did.
func TestLLMConnectorNeverFiresOnTheRequestPath(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"summary\":\"ok\"}"}}]}`)
	}))
	defer srv.Close()

	llm := connectors.NewLLM("custom", srv.URL, "", "test-model", "example.test", 2000)
	h := newHarness(t, config.ModeProtect, []connectors.Connector{llm})

	// Sequence 1: clean traffic from ten distinct sessions. None of these
	// ends in a verdict the enforcement path cares about.
	ts := frozenMs
	for i := 0; i < 20; i++ {
		ip := fmt.Sprintf("198.51.100.%d", 100+i/2) // RFC 5737 range
		d := h.svc.Decide(cleanRequest(ip, ts+int64(i)*1000))
		if d.Verdict != "observe" {
			t.Fatalf("clean request %d scored %q, want observe (fixture drift, not an LLM issue)", i, d.Verdict)
		}
	}
	// Grace window: the fan-out, had anything fired, would have landed
	// within a few milliseconds. Zero after the window is the assert.
	time.Sleep(150 * time.Millisecond)
	mu.Lock()
	got := calls
	mu.Unlock()
	if got != 0 {
		t.Fatalf("LLM endpoint received %d call(s) from 20 clean requests — a request that ends without enforcement must never trigger an LLM call (I3)", got)
	}

	// Sequence 2: the ban ladder. One session, three requests, one ban.
	for _, req := range banGradeSequence("203.0.113.50", ts+30_000) {
		h.svc.Decide(req)
	}
	// The ban fires the fan-out goroutine; poll for the single call.
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		got := calls
		mu.Unlock()
		if got == 1 {
			break
		}
		if got > 1 {
			t.Fatalf("LLM endpoint received %d call(s), want exactly 1 (one ban, one analyst call)", got)
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("the analyst call never arrived (the ban fired but the fan-out did not reach the connector)")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The decoy and throttle requests preceded the ban in the same
	// session and produced no calls; confirm nothing extra arrives late.
	time.Sleep(150 * time.Millisecond)
	mu.Lock()
	got = calls
	mu.Unlock()
	if got != 1 {
		t.Fatalf("final call count = %d, want 1 — the decoy and throttle requests must not call the analyst", got)
	}
}

// TestLLMEventShapeIsCompact pins what the analyst actually sends: one
// JSON chat envelope describing the enforcement event — never a dump of
// the request stream, and bounded. This is the payload the
// documentation promises ("a compact enforcement event").
func TestLLMEventShapeIsCompact(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8192)
		n, _ := r.Body.Read(buf)
		mu.Lock()
		bodies = append(bodies, string(buf[:n]))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{}"}}]}`)
	}))
	defer srv.Close()

	llm := connectors.NewLLM("custom", srv.URL, "", "test-model", "example.test", 2000)
	h := newHarness(t, config.ModeProtect, []connectors.Connector{llm})

	for _, req := range banGradeSequence("203.0.113.51", frozenMs) {
		h.svc.Decide(req)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(bodies)
		mu.Unlock()
		if n > 0 {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("the analyst call never arrived")
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	body := bodies[0]
	mu.Unlock()

	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("analyst request is not JSON: %v (%s)", err, body)
	}
	if msgs, ok := payload["messages"].([]any); !ok || len(msgs) == 0 {
		t.Fatalf("analyst payload lacks the chat envelope's messages: %s", body)
	}
	if len(body) > 4096 {
		t.Errorf("analyst payload is %d bytes — the compact-event promise is broken", len(body))
	}
}
