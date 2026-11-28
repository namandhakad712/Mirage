package service

import (
	"embed"
	"log"
	"net/http"
)

// The operator console: a single-page, zero-dependency human surface over
// the dashboard API, embedded into the binary at build time. Three static
// files (index.html, app.js, style.css) — no CDN, no external fetches, no
// build step; every number on screen arrives through the token-guarded
// API routes in this package.
//
//go:embed console/index.html console/app.js console/style.css
var consoleAssets embed.FS

// consoleFile is one served console asset: its path inside the embed FS
// and the exact Content-Type it answers with.
type consoleFile struct {
	path  string
	ctype string
}

// consoleFiles enumerates the whole console surface. The list is closed —
// no directory listing, no extension guessing, no path traversal: a
// request for anything else under /console/ answers the JSON 404 behind
// the token (see registerConsole).
var consoleFiles = []struct {
	route string
	file  consoleFile
}{
	{"/console", consoleFile{"console/index.html", "text/html; charset=utf-8"}},
	{"/console/app.js", consoleFile{"console/app.js", "text/javascript; charset=utf-8"}},
	{"/console/style.css", consoleFile{"console/style.css", "text/css; charset=utf-8"}},
}

// registerConsole mounts the operator console's static shell.
//
// The shell itself carries no data — it is chrome around API calls that
// are all token-guarded — so it serves without a token: the operator
// authenticates inside the app, once, and the token then rides the
// X-Mirage-Dashboard-Token header on every call (never a URL parameter,
// which would land in proxy logs and browser history; see guard).
func (s *Service) registerConsole(mux *http.ServeMux) {
	for _, cf := range consoleFiles {
		mux.HandleFunc("GET "+cf.route, serveConsoleFile(cf.file))
		mux.HandleFunc(cf.route, s.guard(methodNotAllowed("GET")))
	}
	// Anything else under /console/ stays behind the token and answers
	// the fixed 404: an unauthenticated scan of the dashboard listener
	// learns nothing about what exists.
	mux.HandleFunc("/console/", s.guard(notFound))
}

// serveConsoleFile answers one embedded console file with its fixed
// content type. Cache-Control: no-store keeps upgrades atomic with the
// binary swap; X-Content-Type-Options: nosniff keeps the fixed content
// types honest; Referrer-Policy: no-referrer keeps the operator's
// presence and any token-bearing request out of outbound referrers.
func serveConsoleFile(f consoleFile) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		data, err := consoleAssets.ReadFile(f.path)
		if err != nil {
			// Unreachable in practice: embed guarantees the files at
			// compile time; answer honestly if the impossible happens.
			writeJSON(w, http.StatusInternalServerError, errorBody{Error: "console unavailable"})
			return
		}
		w.Header().Set("Content-Type", f.ctype)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(data); err != nil {
			log.Printf("service: console: write %s: %v", f.path, err)
		}
	}
}
