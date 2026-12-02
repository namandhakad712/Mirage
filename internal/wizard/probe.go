package wizard

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	mirage "github.com/namandhakad712/Mirage"
	"github.com/namandhakad712/Mirage/internal/config"
	"github.com/namandhakad712/Mirage/internal/decoy"
	"github.com/namandhakad712/Mirage/internal/detect"
	"github.com/namandhakad712/Mirage/internal/edge"
	"github.com/namandhakad712/Mirage/internal/events"
	"github.com/namandhakad712/Mirage/internal/model"
	"github.com/namandhakad712/Mirage/internal/service"
	"github.com/namandhakad712/Mirage/internal/store"
)

// dataDir mirrors cmd/mirage's constant: where the engine's rule lists
// live inside the embedded assets.
const dataDir = "data"

// TestResult is one "Test it" outcome: icon-plus-text, never pass/fail by
// color alone (the dashboard rule, applied to the terminal too).
type TestResult struct {
	Name    string
	Pass    bool
	Skipped bool
	Detail  string
}

// HTTPResp is the injectable shape of one remote request, so tests can
// drive the remote checks without a network.
type HTTPResp struct {
	Status int
	Header http.Header
	Body   string
}

// realHTTPGet is the default remote fetch: one request, 15 s timeout,
// no redirects followed beyond the client default — the wizard probes
// the operator's own site, and a hanging origin must not hang setup.
func realHTTPGet(url string) (*HTTPResp, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	return &HTTPResp{Status: resp.StatusCode, Header: resp.Header, Body: string(buf[:n])}, nil
}

// realNSLookup is the default DNS lookup.
func realNSLookup(domain string) ([]string, error) {
	ns, err := net.LookupNS(domain)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ns))
	for _, n := range ns {
		out = append(out, strings.TrimSuffix(n.Host, "."))
	}
	return out, nil
}

// isOnCloudflare reports whether the domain's nameservers are
// Cloudflare's (any *.ns.cloudflare.com host).
func isOnCloudflare(nameservers []string) bool {
	for _, ns := range nameservers {
		if strings.HasSuffix(ns, ".ns.cloudflare.com") {
			return true
		}
	}
	return false
}

// engineProbe proves the WRITTEN configuration end to end through the
// real decision path — the same wiring `mirage serve` uses, on an
// in-memory store, with no process started and no file mutated. The
// operator's file stays in LOOK mode; the probe runs a throwaway copy
// with traps temporarily on, because LOOK by definition serves no
// decoys and there is nothing decoy-shaped to test otherwise.
//
// The check itself: one request to a catalog decoy path through the full
// edge; PASS requires the origin to be untouched, a decoy served in its
// place, and the event recorded where the console would read it.
func engineProbe(cfg *config.Config) TestResult {
	probeCfg := *cfg
	probeCfg.Mode = config.ModeTripwires

	rules, err := detect.LoadRulesFS(mirage.Assets, dataDir, probeCfg.Decoys.CatalogPath, probeCfg.ProtectedRoutes)
	if err != nil {
		return TestResult{Name: "engine wiring", Detail: fmt.Sprintf("load engine rules: %v", err)}
	}
	eng := detect.New(rules)
	cat, err := decoy.LoadFS(mirage.Assets, probeCfg.Decoys.CatalogPath)
	if err != nil {
		return TestResult{Name: "engine wiring", Detail: fmt.Sprintf("load decoy catalog: %v", err)}
	}
	if len(cat.Entries) == 0 {
		return TestResult{Name: "engine wiring", Detail: "decoy catalog is empty — nothing to serve"}
	}
	path := cat.Entries[0].Path

	st := store.NewMemoryStore()
	q := events.NewQueue(events.DefaultQueueCapacity)
	svc, err := service.New(&probeCfg, eng, cat, st, q, nil, nil, service.Options{})
	if err != nil {
		return TestResult{Name: "engine wiring", Detail: fmt.Sprintf("wire service: %v", err)}
	}
	// Generous watchdog budget: the probe makes one cold request, and a
	// slow first decide is a timing fact, not a fail-open to report.
	e, err := edge.New(&probeCfg, svc, edge.Options{DecideBudget: 10 * time.Second})
	if err != nil {
		return TestResult{Name: "engine wiring", Detail: fmt.Sprintf("wire edge: %v", err)}
	}

	// The service's background drainer moves events from the queue into
	// the store (the same loop `mirage serve` runs); Start/Stop give the
	// probe the real lifecycle, not a hand-rolled shortcut.
	runCtx, cancelRun := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelRun()
	svc.Start(runCtx)
	defer func() { _ = svc.Stop(runCtx) }()

	originHits := 0
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "origin-ok")
	})
	hh := e.Wrap(origin)

	req, err := http.NewRequest(http.MethodGet, path, nil)
	if err != nil {
		return TestResult{Name: "engine wiring", Detail: fmt.Sprintf("build probe request: %v", err)}
	}
	req.RemoteAddr = "203.0.113.90:54321" // RFC 5737 documentation range
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36")
	rec := httptest.NewRecorder()
	hh.ServeHTTP(rec, req)

	// The drainer ticks every 250 ms; poll for the event instead of
	// sleeping a fixed time, so the probe is as fast as the machine and
	// no slower.
	verdict := ""
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		evs, err := st.RecentEvents(runCtx, 10)
		if err != nil {
			return TestResult{Name: "engine wiring", Detail: fmt.Sprintf("read events back: %v", err)}
		}
		for _, ev := range evs {
			if ev.Path == path && ev.Decision != nil {
				verdict = ev.Decision.Verdict
			}
		}
		if verdict != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	servedDecoy := rec.Body.String() != "origin-ok" && rec.Code == http.StatusOK
	if originHits == 0 && servedDecoy && verdict == model.VerdictDecoyRoute {
		noindex := rec.Header().Get("X-Robots-Tag")
		detail := fmt.Sprintf(
			"asked for %s through the full decision path with your configuration: Mirage served the decoy, your real site never saw the request, and the event landed where the console reads it", path)
		if noindex != "" {
			detail += fmt.Sprintf(" (decoy carries X-Robots-Tag: %s, so search engines are told to ignore it)", noindex)
		}
		return TestResult{Name: "engine wiring", Pass: true, Detail: detail}
	}
	return TestResult{Name: "engine wiring", Detail: fmt.Sprintf(
		"probe of %s: origin hit %d time(s), verdict %q, response %d — expected the decoy to be served and the origin untouched",
		path, originHits, verdict, rec.Code)}
}

// remoteDecoyCheck fetches one decoy path on the deployed site and looks
// for the noindex header every Mirage decoy carries (I12). This is the
// Cloudflare Test-it: the worker is the thing serving the decoy, so the
// header on the live site is the proof the deploy happened and the decoy
// is answering.
func remoteDecoyCheck(get func(string) (*HTTPResp, error), base, path string) TestResult {
	url := strings.TrimSuffix(base, "/") + path
	resp, err := get(url)
	if err != nil {
		return TestResult{Name: "live decoy check", Detail: fmt.Sprintf(
			"could not reach %s: %v — deploy the worker first (step above), then re-run: mirage init --stack cloudflare --domain %s",
			url, err, hostOf(base))}
	}
	robots := resp.Header.Get("X-Robots-Tag")
	if strings.Contains(robots, "noindex") {
		return TestResult{Name: "live decoy check", Pass: true, Detail: fmt.Sprintf(
			"%s answered %d with X-Robots-Tag: %s — a Mirage decoy is live on your site (that is the point: scouts get this, visitors never do)",
			url, resp.Status, robots)}
	}
	return TestResult{Name: "live decoy check", Detail: fmt.Sprintf(
		"%s answered %d without Mirage's noindex header — either the worker is not deployed on this route yet, or your real app answered the path itself. Check the deploy step above and re-run this test",
		url, resp.Status)}
}

// hostOf extracts the host from a base URL for messages.
func hostOf(base string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://")
	if i := strings.IndexByte(s, '/'); i > 0 {
		s = s[:i]
	}
	return s
}

// domainReport is the "I don't know" probe: what a scout would see on
// the operator's own site today. Every catalog decoy path is requested
// once (wizard time, the operator's own domain), and the answer is
// reported in plain English: which addresses exist, which do not, and
// what Mirage would change about that.
func domainReport(get func(string) (*HTTPResp, error), cfg *config.Config, domain string) []string {
	cat, err := decoy.LoadFS(mirage.Assets, cfg.Decoys.CatalogPath)
	if err != nil {
		return []string{fmt.Sprintf("load decoy catalog: %v", err)}
	}
	base := "https://" + domain
	var lines []string
	lines = append(lines, fmt.Sprintf(
		"Asking your site for the addresses scouts check first (https://%s):", domain))
	exist := 0
	for i, e := range cat.Entries {
		if i >= 6 {
			lines = append(lines, fmt.Sprintf("  … and %d more", len(cat.Entries)-6))
			break
		}
		resp, err := get(base + e.Path)
		switch {
		case err != nil:
			lines = append(lines, fmt.Sprintf("  %s — could not reach (%v)", e.Path, err))
		case resp.Status >= 200 && resp.Status < 300:
			exist++
			lines = append(lines, fmt.Sprintf("  %s — already answers (%d). Real page: Mirage keeps it and watches who asks oddly.", e.Path, resp.Status))
		case resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden:
			exist++
			lines = append(lines, fmt.Sprintf("  %s — asks for a login (%d). Interesting to a scout.", e.Path, resp.Status))
		default:
			lines = append(lines, fmt.Sprintf("  %s — %d. Scouts get nothing here today; Mirage would plant a decoy that answers.", e.Path, resp.Status))
		}
	}
	if exist == 0 {
		lines = append(lines, "None of them exist today. That is normal — and it is exactly what decoys change: they make these addresses answer with harmless fakes, so scouts waste their time and you see them coming.")
	}
	return lines
}
