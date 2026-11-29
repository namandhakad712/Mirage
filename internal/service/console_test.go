package service

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/namandhakad712/Mirage/internal/config"
	"github.com/namandhakad712/Mirage/internal/connectors"
)

// The console tests cover three surfaces: the /api/overview fold, the
// embedded shell's serving discipline, and the auth boundary that wraps
// everything the shell does not need.

// TestOverviewFoldsTheLadder drives the three-request attack ladder
// through the service and asserts the overview's aggregate: every verdict
// counted once, the honeytoken use counted, one client with the peak
// request score and the newest verdict last, and the hottest signals in
// deterministic order.
func TestOverviewFoldsTheLadder(t *testing.T) {
	h := newHarness(t, config.ModeProtect, []connectors.Connector{newFakeConnector(nil)})
	handler := h.svc.Handler()
	ip := "203.0.113.71"

	h.svc.Start(context.Background())
	for _, r := range banGradeSequence(ip, frozenMs) {
		h.svc.Decide(r)
	}
	if err := h.svc.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}

	rec, body := doReq(t, handler, "GET", "/api/overview", "header", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	assertJSONHeaders(t, rec)

	var ov struct {
		Window struct {
			FromMs int64 `json:"from_ms"`
			ToMs   int64 `json:"to_ms"`
		} `json:"window"`
		Events         int            `json:"events"`
		Verdicts       map[string]int `json:"verdicts"`
		DecoyRoutes    int            `json:"decoy_routes"`
		HoneytokenUses int            `json:"honeytoken_uses"`
		Signals        []struct {
			Code  string `json:"code"`
			Count int    `json:"count"`
		} `json:"signals"`
		Clients []struct {
			IP             string `json:"ip"`
			SessionKey     string `json:"session_key"`
			Requests       int    `json:"requests"`
			MaxScore       int    `json:"max_score"`
			LastVerdict    string `json:"last_verdict"`
			LastReasonCode string `json:"last_reason_code"`
		} `json:"clients"`
	}
	if err := json.Unmarshal([]byte(body), &ov); err != nil {
		t.Fatalf("body %q is not an overview: %v", body, err)
	}

	if ov.Events != 3 {
		t.Fatalf("events = %d, want 3", ov.Events)
	}
	if len(ov.Verdicts) != 3 || ov.Verdicts["decoy_route"] != 1 ||
		ov.Verdicts["throttle"] != 1 || ov.Verdicts["ban"] != 1 {
		t.Fatalf("verdicts = %+v, want one each of decoy_route, throttle, ban", ov.Verdicts)
	}
	if ov.DecoyRoutes != 1 {
		t.Fatalf("decoy_routes = %d, want 1", ov.DecoyRoutes)
	}
	if ov.HoneytokenUses != 1 {
		t.Fatalf("honeytoken_uses = %d, want 1", ov.HoneytokenUses)
	}
	if ov.Window.ToMs < ov.Window.FromMs {
		t.Fatalf("window %d..%d runs backwards", ov.Window.FromMs, ov.Window.ToMs)
	}
	// Hottest signal first (scanner_path fired twice); ties break by code.
	wantSignals := [][2]string{
		{"scanner_path", "2"}, {"honeytoken_use", "1"}, {"ua_suspicious", "1"},
	}
	if len(ov.Signals) != len(wantSignals) {
		t.Fatalf("signals = %+v, want %v", ov.Signals, wantSignals)
	}
	for i, w := range wantSignals {
		if ov.Signals[i].Code != w[0] {
			t.Fatalf("signals[%d].code = %q, want %q", i, ov.Signals[i].Code, w[0])
		}
	}
	// One client, three requests, peak at the honeytoken score, newest
	// verdict last.
	if len(ov.Clients) != 1 {
		t.Fatalf("clients = %+v, want exactly one", ov.Clients)
	}
	c := ov.Clients[0]
	if c.IP != ip || c.Requests != 3 || c.LastVerdict != "ban" || c.LastReasonCode != "SIG-104" {
		t.Fatalf("client = %+v, want ip %s, 3 requests, ban/SIG-104 last", c, ip)
	}
	if c.MaxScore != 50 {
		t.Fatalf("max_score = %d, want the honeytoken peak 50", c.MaxScore)
	}
}

// TestOverviewEmptyShape asserts the empty overview stays a valid shape:
// empty map and slices, not nulls — the console renders from day zero.
func TestOverviewEmptyShape(t *testing.T) {
	h := newHarness(t, config.ModeLook, nil)
	handler := h.svc.Handler()

	rec, body := doReq(t, handler, "GET", "/api/overview", "header", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	for _, want := range []string{`"verdicts":{}`, `"signals":[]`, `"clients":[]`, `"events":0`} {
		if !strings.Contains(body, want) {
			t.Fatalf("body %q lacks %q", body, want)
		}
	}
}

// TestOverviewAuthAndMethod asserts the overview sits behind the token
// and the method discipline like every other API route.
func TestOverviewAuthAndMethod(t *testing.T) {
	h := newHarness(t, config.ModeLook, nil)
	handler := h.svc.Handler()

	rec, body := doReq(t, handler, "GET", "/api/overview", "header", "wrong-token", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong token: status = %d, want 403", rec.Code)
	}
	if body != `{"error":"unauthorized"}`+"\n" {
		t.Fatalf("wrong-token body = %q", body)
	}

	rec, body = doReq(t, handler, "POST", "/api/overview", "header", testToken, "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", rec.Code)
	}
	if rec.Header().Get("Allow") != "GET" {
		t.Fatalf("allow = %q, want GET", rec.Header().Get("Allow"))
	}
	if body != `{"error":"method not allowed"}`+"\n" {
		t.Fatalf("POST body = %q", body)
	}
}

// TestConsoleShellServesWithoutToken asserts the three static console
// routes answer tokenless (chrome only — the shell carries no data), with
// fixed content types and hardening headers, and that nothing in them
// echoes secrets.
func TestConsoleShellServesWithoutToken(t *testing.T) {
	h := newHarness(t, config.ModeLook, nil)
	handler := h.svc.Handler()

	for _, tc := range []struct{ route, ctype string }{
		{"/console", "text/html; charset=utf-8"},
		{"/console/app.js", "text/javascript; charset=utf-8"},
		{"/console/style.css", "text/css; charset=utf-8"},
	} {
		rec, body := doReq(t, handler, "GET", tc.route, "", "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", tc.route, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != tc.ctype {
			t.Fatalf("GET %s: content-type = %q, want %q", tc.route, got, tc.ctype)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("GET %s: missing nosniff", tc.route)
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("GET %s: missing no-referrer", tc.route)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s: cache-control = %q, want no-store", tc.route, rec.Header().Get("Cache-Control"))
		}
		if strings.Contains(body, testToken) {
			t.Fatalf("GET %s: body leaks the dashboard token", tc.route)
		}
		if body == "" {
			t.Fatalf("GET %s: empty body", tc.route)
		}
	}
}

// TestConsoleSubpathsStayGuarded asserts the closed list: anything under
// /console/ that is not one of the three shell files answers the JSON 404
// — behind the token, so an unauthenticated scan of the dashboard
// listener learns nothing.
func TestConsoleSubpathsStayGuarded(t *testing.T) {
	h := newHarness(t, config.ModeLook, nil)
	handler := h.svc.Handler()

	for _, route := range []string{"/console/nope", "/console/", "/console/assets/x"} {
		rec, _ := doReq(t, handler, "GET", route, "", "", "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s tokenless: status = %d, want 403", route, rec.Code)
		}
		rec, body := doReq(t, handler, "GET", route, "header", testToken, "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s with token: status = %d, want 404", route, rec.Code)
		}
		if body != `{"error":"not found"}`+"\n" {
			t.Fatalf("GET %s: body = %q", route, body)
		}
	}

	// A matched route with the wrong method still names the right one.
	rec, body := doReq(t, handler, "POST", "/console", "header", testToken, "")
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET" {
		t.Fatalf("POST /console: status = %d, allow = %q", rec.Code, rec.Header().Get("Allow"))
	}
	if body != `{"error":"method not allowed"}`+"\n" {
		t.Fatalf("POST /console: body = %q", body)
	}
}
