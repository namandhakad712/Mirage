package service

import (
	"net/http"
	"sort"

	"github.com/namandhakad712/Mirage/internal/model"
)

// Overview constants. The overview is a pulse check, not an analytics
// engine: one bounded read of the newest stored events, folded in memory
// on every render. No second store schema grows out of a leaderboard.
const (
	// overviewEventWindow bounds the events /api/overview aggregates.
	// Five hundred requests cover a meaningful recent past while staying
	// a single bounded read even on a busy box.
	overviewEventWindow = 500

	// overviewTopClients caps the per-client leaderboard: enough rows to
	// show the scanner, the enumerator and the brute-forcer at once, few
	// enough to stay legible on one screen.
	overviewTopClients = 8
)

// signalHoneytokenUse is the spec's signal name (SIGNALS.md table, order
// 4). The engine's signal table lives in detect; the overview keys on the
// wire name only, so no cross-package dependency grows out of one counter.
const signalHoneytokenUse = "honeytoken_use"

// overviewWindowJSON is the span the aggregation covered. Both zero means
// "no events yet" — not a trip to 1970.
type overviewWindowJSON struct {
	FromMs int64 `json:"from_ms"`
	ToMs   int64 `json:"to_ms"`
}

// overviewSignalJSON is one signal's recent frequency, hottest first.
type overviewSignalJSON struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

// overviewClientJSON is one client's recent activity: request volume,
// peak request score, and the newest decision it drew.
type overviewClientJSON struct {
	IP             string `json:"ip"`
	SessionKey     string `json:"session_key"`
	Requests       int    `json:"requests"`
	MaxScore       int    `json:"max_score"`
	LastVerdict    string `json:"last_verdict"`
	LastReasonCode string `json:"last_reason_code"`
	LastTsMs       int64  `json:"last_ts_ms"`
}

// overviewResponse is the /api/overview body: the console's opening
// picture, folded from the newest stored events.
type overviewResponse struct {
	Window         overviewWindowJSON   `json:"window"`
	Events         int                  `json:"events"`
	Verdicts       map[string]int       `json:"verdicts"`
	Signals        []overviewSignalJSON `json:"signals"`
	Clients        []overviewClientJSON `json:"clients"`
	DecoyRoutes    int                  `json:"decoy_routes"`
	HoneytokenUses int                  `json:"honeytoken_uses"`
}

// overviewClientAgg is the in-progress per-client fold.
type overviewClientAgg struct {
	sessionKey  string
	requests    int
	maxScore    int
	lastVerdict string
	lastReason  string
	lastTsMs    int64
}

// handleOverview answers the console's opening picture: the newest stored
// events, folded into one bounded response. Verdict keys are the spec's
// rung names; a rung that never occurred is simply absent from the map —
// the console owns the fixed ladder order, so rendering stays stable.
func (s *Service) handleOverview(w http.ResponseWriter, r *http.Request) {
	events, err := s.st.RecentEvents(r.Context(), overviewEventWindow)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorBody{Error: "store unavailable"})
		return
	}
	resp := overviewResponse{
		Verdicts: map[string]int{},
		Signals:  []overviewSignalJSON{},
		Clients:  []overviewClientJSON{},
		Events:   len(events),
	}
	if len(events) > 0 {
		// RecentEvents is newest-first: the window spans oldest..newest.
		resp.Window = overviewWindowJSON{
			FromMs: events[len(events)-1].TsMs,
			ToMs:   events[0].TsMs,
		}
	}
	signalCounts := map[string]int{}
	clients := map[string]*overviewClientAgg{}

	// Walk oldest-first so every "last" below ends on the newest event.
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if ev.Decision != nil {
			resp.Verdicts[ev.Decision.Verdict]++
			if ev.Decision.Verdict == model.VerdictDecoyRoute {
				resp.DecoyRoutes++
			}
			for _, sig := range ev.Decision.Signals {
				signalCounts[sig]++
				if sig == signalHoneytokenUse {
					resp.HoneytokenUses++
				}
			}
			agg, ok := clients[ev.ClientIP]
			if !ok {
				agg = &overviewClientAgg{sessionKey: ev.SessionKey}
				clients[ev.ClientIP] = agg
			}
			agg.requests++
			if ev.Decision.RequestScore > agg.maxScore {
				agg.maxScore = ev.Decision.RequestScore
			}
			agg.lastVerdict = ev.Decision.Verdict
			agg.lastReason = ev.Decision.ReasonCode
			agg.lastTsMs = ev.TsMs
			continue
		}
		agg, ok := clients[ev.ClientIP]
		if !ok {
			agg = &overviewClientAgg{sessionKey: ev.SessionKey}
			clients[ev.ClientIP] = agg
		}
		agg.requests++
		agg.lastTsMs = ev.TsMs
	}

	// Signals: count descending, then code ascending — deterministic for
	// identical activity.
	codes := make([]string, 0, len(signalCounts))
	for code := range signalCounts {
		codes = append(codes, code)
	}
	sort.Slice(codes, func(i, j int) bool {
		if signalCounts[codes[i]] != signalCounts[codes[j]] {
			return signalCounts[codes[i]] > signalCounts[codes[j]]
		}
		return codes[i] < codes[j]
	})
	for _, code := range codes {
		resp.Signals = append(resp.Signals, overviewSignalJSON{Code: code, Count: signalCounts[code]})
	}

	// Clients: requests descending, then peak score, then IP — the same
	// determinism for the leaderboard.
	ips := make([]string, 0, len(clients))
	for ip := range clients {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		a, b := clients[ips[i]], clients[ips[j]]
		if a.requests != b.requests {
			return a.requests > b.requests
		}
		if a.maxScore != b.maxScore {
			return a.maxScore > b.maxScore
		}
		return ips[i] < ips[j]
	})
	for i, ip := range ips {
		if i >= overviewTopClients {
			break
		}
		a := clients[ip]
		resp.Clients = append(resp.Clients, overviewClientJSON{
			IP:             ip,
			SessionKey:     a.sessionKey,
			Requests:       a.requests,
			MaxScore:       a.maxScore,
			LastVerdict:    a.lastVerdict,
			LastReasonCode: a.lastReason,
			LastTsMs:       a.lastTsMs,
		})
	}
	writeJSON(w, http.StatusOK, resp)
}
