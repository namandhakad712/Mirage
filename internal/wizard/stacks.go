package wizard

import (
	"fmt"
	"io"
	"strings"

	mirage "github.com/namandhakad712/Mirage"
	"github.com/namandhakad712/Mirage/internal/decoy"
)

// Stack registry: the menu the operator picks from, in display order.
// The labels are the exact question options; no jargon ("VPS" comes
// only after "my own server").
type stackChoice struct {
	ID    string
	Label string
}

var stackMenu = []stackChoice{
	{"cloudflare", "Cloudflare"},
	{"wordpress", "WordPress (shared hosting)"},
	{"nginx", "nginx, or my own server (VPS)"},
	{"apache", "Apache, or cPanel (.htaccess)"},
	{"vercel", "Vercel or Netlify"},
	{"unknown", "I don't know"},
}

// stackByID finds a menu entry (also accepting its label, case-blind:
// "Nginx" and "nginx" are the same answer).
func stackByID(id string) (stackChoice, bool) {
	for _, s := range stackMenu {
		if strings.EqualFold(s.ID, id) || strings.EqualFold(s.Label, id) {
			return s, true
		}
	}
	return stackChoice{}, false
}

// tokenPathNote is the verified Cloudflare navigation for API tokens.
// Cloudflare moves its dashboard occasionally; this path was verified
// against Cloudflare's own documentation in November 2026 and carries the
// date so staleness is visible, not silent.
const tokenPathNote = `  Cloudflare dashboard → My Profile → API Tokens → Create Token → Create Custom Token
  (direct link: https://dash.cloudflare.com/profile/api-tokens — path verified November 2026)`

// runStack drives the chosen stack's checklist. Every stack ends with the
// same two guarantees: a written, validated configuration, and the LOOK
// lock — the 7 days of watching before enforcement can be switched on.
func runStack(rc *runCtx, stack stackChoice) error {
	switch stack.ID {
	case "cloudflare":
		return runCloudflare(rc)
	case "wordpress":
		return runWordPress(rc)
	case "nginx":
		return runNginx(rc)
	case "apache":
		return runApache(rc)
	case "vercel":
		return runVercel(rc)
	case "unknown":
		return runUnknown(rc)
	}
	return fmt.Errorf("wizard: unknown stack %q", stack.ID)
}

// cloudflareSteps is the Cloudflare checklist shared by the Cloudflare
// and WordPress paths (WordPress has no adapter yet; Cloudflare in front
// of it works today and is the recommended safe path).
func cloudflareSteps(rc *runCtx) error {
	domain := rc.domain()

	// Step: is the domain on Cloudflare?
	fmt.Fprintf(rc.out, "\nStep 1 — is your site on Cloudflare?\n")
	if domain == "" {
		fmt.Fprintf(rc.out, `  No domain given, so this check is skipped. Nothing is lost: Mirage's
  Cloudflare worker sits in front of your site and never touches where
  your DNS lives. If you are not on Cloudflare yet, read the note below
  before moving anything.
`)
	} else {
		ns, err := rc.lookupNS(domain)
		if err != nil {
			fmt.Fprintf(rc.out, "  Could not look up your domain's nameservers (%v).\n", err)
		} else if isOnCloudflare(ns) {
			fmt.Fprintf(rc.out, "  Yes — %s uses Cloudflare nameservers (%s). Good; the worker can go live.\n",
				domain, strings.Join(ns, ", "))
		} else {
			fmt.Fprintf(rc.out, "  Not yet: %s points at %s.\n", domain, strings.Join(ns, ", "))
		}
	}
	fmt.Fprintf(rc.out, `  DNS safety, in case you are moving a domain TO Cloudflare: Mirage never
  changes your nameservers — that is a decision you make in Cloudflare's
  dashboard. If you do it, EMAIL travels with DNS: before switching, open
  Cloudflare dashboard → your domain → DNS → Records, write down (or
  screenshot) every record, especially the ones named MX — those deliver
  your email. Moving without them means mail stops. List first, move second.
`)

	// Step: the API token (instructions only — I11: the token lives in an
	// environment variable, never in any Mirage file).
	fmt.Fprintf(rc.out, "\nStep 2 — a Cloudflare API token (one-time, 2 minutes)\n")
	fmt.Fprintf(rc.out, `  Mirage's deploy step needs a token that can edit your zone and deploy
  workers. Create it here:
%s
  Give it the smallest set that works: Zone (Edit) and Workers Scripts
  (Edit). The names in the dropdown are Cloudflare's; if they moved,
  choose whatever covers editing the zone and deploying workers.

  IMPORTANT: Mirage never writes this token into mirage.yaml or any other
  file. It stays in your shell only:
      export CLOUDFLARE_API_TOKEN=paste-it-here
  When you are done deploying you can delete the token in the same page.
`, tokenPathNote)

	// Step: wrangler.toml (generated, backed up, undoable).
	fmt.Fprintf(rc.out, "\nStep 3 — the worker's configuration file\n")
	w := fmt.Sprintf(`# mirage-generated/wrangler.toml — written by "mirage init" on %s
# Put this file in the Mirage checkout at packages/mirage-worker/wrangler.toml
# (the repository ships without one — the configuration is yours).
name = "mirage-worker"
main = "dist/worker.js"
compatibility_date = "2026-11-01"

# Production traffic: bind the worker to your zone. Uncomment and put
# your domain in. Until then the worker answers on its preview URL only.
# routes = [
#   { pattern = "%s/*", zone_name = "%s" },
# ]
`, rc.now.UTC().Format("2006-01-02"), domainOrExample(domain), domainOrExample(domain))
	if err := rc.writeFile(GeneratedDir(rc.opts.ConfigPath)+"/wrangler.toml", []byte(w),
		"Cloudflare worker deploy configuration (copy to packages/mirage-worker/)"); err != nil {
		return err
	}
	fmt.Fprintf(rc.out, "  Wrote it. Copy it into the Mirage repository as packages/mirage-worker/wrangler.toml.\n")

	// Step: deploy.
	fmt.Fprintf(rc.out, "\nStep 4 — deploy\n")
	fmt.Fprintf(rc.out, `  On your machine, in the Mirage repository:
      cd packages/mirage-worker
      npm ci
      npm run build
      npx wrangler deploy
  Then open the routes lines in wrangler.toml (your domain, no comment
  marks) and run npx wrangler deploy once more to take real traffic.
`)

	// Step: Test it — the live decoy check.
	fmt.Fprintf(rc.out, "\nStep 5 — Test it\n")
	if domain == "" {
		rc.addResult(TestResult{Name: "live decoy check", Skipped: true, Detail: fmt.Sprintf(
			"skipped: no domain given — re-run when ready: mirage init --stack cloudflare --domain yoursite.com --force")})
		fmt.Fprintf(rc.out, "  Skipped (no domain given). You can re-run the whole path later with:\n")
		fmt.Fprintf(rc.out, "      mirage init --stack cloudflare --domain yoursite.com --force\n")
	} else {
		cat, err := decoy.LoadFS(mirage.Assets, rc.loadedConfig.Decoys.CatalogPath)
		if err == nil && len(cat.Entries) > 0 {
			res := remoteDecoyCheck(rc.httpGet(), "https://"+domain, cat.Entries[0].Path)
			rc.addResult(res)
			printResult(rc.out, res)
		} else {
			rc.addResult(TestResult{Name: "live decoy check", Detail: fmt.Sprintf("load catalog: %v", err)})
		}
	}
	fmt.Fprintf(rc.out, "  (The worker keeps its own logs: npx wrangler tail shows decisions as they happen.\n")
	fmt.Fprintf(rc.out, "   The mirage console on this machine is for the local engine — two windows, one truth: the spec.)\n")
	return nil
}

func runCloudflare(rc *runCtx) error {
	if err := rc.writeStarter(); err != nil {
		return err
	}
	return cloudflareSteps(rc)
}

func runWordPress(rc *runCtx) error {
	if err := rc.writeStarter(); err != nil {
		return err
	}
	fmt.Fprintf(rc.out, "\nWordPress today, honestly: there is no Mirage plugin for WordPress yet\n")
	fmt.Fprintf(rc.out, `  (it is planned — a small PHP plugin that serves the same decoys). What
  works today without touching your hosting: Cloudflare in front of your
  WordPress site. Same decoys, same engine, nothing installed on the
  server. So the steps below are the Cloudflare ones.
`)
	return cloudflareSteps(rc)
}

func runNginx(rc *runCtx) error {
	if err := rc.writeStarter(); err != nil {
		return err
	}

	fmt.Fprintf(rc.out, "\nStep 1 — the nginx piece\n")
	cat, err := decoy.LoadFS(mirage.Assets, rc.loadedConfig.Decoys.CatalogPath)
	decoyPaths := []string{}
	if err == nil {
		for _, e := range cat.Entries {
			decoyPaths = append(decoyPaths, e.Path)
		}
	}
	snip := fmt.Sprintf(`# mirage-generated/nginx-mirage.conf — written by "mirage init" on %s
# Mirage is a small local guard: nginx hands it traffic, Mirage scores it,
# serves decoys itself, and passes everything else to your real site.

# RECOMMENDED — send ALL traffic through Mirage (inside your server { } block).
# Mirage needs to see every request to recognize a scout (a session is
# scored across requests; seeing only some of them is half an engine):
#
#     location / {
#         proxy_pass http://127.0.0.1:8080;
#         proxy_set_header Host $host;
#         proxy_set_header X-Forwarded-For $remote_addr;
#         proxy_set_header X-Forwarded-Proto $scheme;
#     }
#
# Start Mirage first, pointed at your real site:
#     mirage serve --config mirage.yaml --upstream http://127.0.0.1:9000
# then reload: sudo nginx -s reload

# ALTERNATIVE (weaker) — only if you cannot route everything: the decoy
# addresses alone. Mirage serves the decoys but scores only what it sees:
%s
`, rc.now.UTC().Format("2006-01-02"), nginxPerPath(decoyPaths))
	if err := rc.writeFile(GeneratedDir(rc.opts.ConfigPath)+"/nginx-mirage.conf", []byte(snip),
		"nginx location snippet (copy into your server block)"); err != nil {
		return err
	}
	fmt.Fprintf(rc.out, "  Wrote the snippet. Copy the location block into your site's server { } block.\n")
	fmt.Fprintf(rc.out, "  (Mirage reads the traffic that flows through it. Reading nginx's access.log file\n")
	fmt.Fprintf(rc.out, "   separately is not part of this release — if traffic goes through Mirage, that is enough.)\n")

	fmt.Fprintf(rc.out, "\nStep 2 — start Mirage\n")
	fmt.Fprintf(rc.out, "      mirage serve --config %s --upstream http://127.0.0.1:9000\n", rc.opts.ConfigPath)
	fmt.Fprintf(rc.out, "  (9000 is your real site's port; adjust.) Then reload nginx.\n")

	fmt.Fprintf(rc.out, "\nStep 3 — Test it\n")
	res := engineProbe(rc.loadedConfig)
	rc.addResult(res)
	printResult(rc.out, res)
	return nil
}

func runApache(rc *runCtx) error {
	if err := rc.writeStarter(); err != nil {
		return err
	}

	fmt.Fprintf(rc.out, "\nStep 1 — the .htaccess piece\n")
	fmt.Fprintf(rc.out, `  The plain truth first: this path needs your host to allow two Apache
  modules, mod_rewrite and mod_proxy. Most managed hosting does NOT allow
  mod_proxy — and without it, .htaccess cannot hand requests to Mirage.
  If yours does not: the no-server-access answer is Cloudflare in front
  of your site (re-run: mirage init --stack cloudflare).
`)
	cat, err := decoy.LoadFS(mirage.Assets, rc.loadedConfig.Decoys.CatalogPath)
	decoyPaths := []string{}
	if err == nil {
		for _, e := range cat.Entries {
			decoyPaths = append(decoyPaths, e.Path)
		}
	}
	snip := fmt.Sprintf(`# mirage-generated/htaccess-mirage.conf — written by "mirage init" on %s
# Paste into the .htaccess file in your site's web root.
# Requires: mod_rewrite + mod_proxy enabled, AllowOverride permitting them.
# Mirage must be running and reachable at 127.0.0.1:8080 (see mirage serve).

RewriteEngine On
%s
`, rc.now.UTC().Format("2006-01-02"), htaccessRules(decoyPaths))
	if err := rc.writeFile(GeneratedDir(rc.opts.ConfigPath)+"/htaccess-mirage.conf", []byte(snip),
		"Apache .htaccess rules for the decoy paths (needs mod_proxy)"); err != nil {
		return err
	}

	fmt.Fprintf(rc.out, "\nStep 2 — start Mirage\n")
	fmt.Fprintf(rc.out, "      mirage serve --config %s --upstream http://127.0.0.1:9000\n", rc.opts.ConfigPath)

	fmt.Fprintf(rc.out, "\nStep 3 — Test it\n")
	res := engineProbe(rc.loadedConfig)
	rc.addResult(res)
	printResult(rc.out, res)
	return nil
}

func runVercel(rc *runCtx) error {
	if err := rc.writeStarter(); err != nil {
		return err
	}
	fmt.Fprintf(rc.out, "\nVercel / Netlify, honestly: not yet\n")
	fmt.Fprintf(rc.out, `  The Mirage adapter that runs as edge middleware on Vercel and Netlify
  is not built yet (it is on the roadmap). What works today with either
  as your host: put Cloudflare in front of the domain (Cloudflare in
  front of anything works, whatever the origin):
      mirage init --stack cloudflare
  Your configuration is still written and valid — when the adapter ships,
  the same file drives it.
`)
	return nil
}

func runUnknown(rc *runCtx) error {
	if err := rc.writeStarter(); err != nil {
		return err
	}
	fmt.Fprintf(rc.out, "\nWhat a scout would see at your door\n")
	domain := rc.domain()
	if domain == "" {
		fmt.Fprintf(rc.out, `  No domain given, so this look is skipped. Re-run with one to see it:
      mirage init --stack unknown --domain yoursite.com --force
`)
	} else {
		for _, line := range domainReport(rc.httpGet(), rc.loadedConfig, domain) {
			fmt.Fprintln(rc.out, line)
		}
		ns, err := rc.lookupNS(domain)
		if err == nil && isOnCloudflare(ns) {
			fmt.Fprintf(rc.out, "  Your domain is already on Cloudflare — the easiest path is the worker:\n")
			fmt.Fprintf(rc.out, "      mirage init --stack cloudflare --domain %s --force\n", domain)
		} else {
			fmt.Fprintf(rc.out, `  Best next step: if you can run one program on your server (or a small
  one anywhere), the nginx path fits. If you cannot touch the server at
  all, Cloudflare in front of your site needs nothing from it.
`)
		}
	}

	fmt.Fprintf(rc.out, "\nTest it\n")
	res := engineProbe(rc.loadedConfig)
	rc.addResult(res)
	printResult(rc.out, res)
	return nil
}

// nginxPerPath renders the alternative per-decoy-path location blocks.
func nginxPerPath(paths []string) string {
	var b strings.Builder
	for _, p := range paths {
		fmt.Fprintf(&b, "#     location %s { proxy_pass http://127.0.0.1:8080; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $remote_addr; }\n", p)
	}
	return b.String()
}

// htaccessRules renders one RewriteRule per decoy path. The pattern is
// matched against the path without the leading slash.
func htaccessRules(paths []string) string {
	var b strings.Builder
	for _, p := range paths {
		pat := strings.TrimPrefix(p, "/")
		fmt.Fprintf(&b, "RewriteRule ^%s$ http://127.0.0.1:8080%s [P,L]\n", regexEscapePath(pat), p)
	}
	return b.String()
}

// regexEscapePath escapes regex metacharacters in a path segment so the
// dot in ".env" is a literal dot.
func regexEscapePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		switch r {
		case '.', '/', '-':
			// '.' and '/' are the two metacharacters-ish that appear in
			// catalog paths ('/' is literal in RewriteRule patterns; '-' is
			// safe outside character classes).
			if r == '.' {
				b.WriteString(`\.`)
			} else {
				b.WriteRune(r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// domainOrExample fills a wrangler template when no domain is known.
func domainOrExample(domain string) string {
	if domain == "" {
		return "example.com"
	}
	return domain
}

// printResult renders one Test-it outcome: the word PASS or FAIL next to
// an icon, then the detail — status is never communicated by a mark
// alone.
func printResult(w io.Writer, res TestResult) {
	switch {
	case res.Skipped:
		fmt.Fprintf(w, "  [–] %s: SKIPPED — %s\n", res.Name, res.Detail)
	case res.Pass:
		fmt.Fprintf(w, "  [+] %s: PASS — %s\n", res.Name, res.Detail)
	default:
		fmt.Fprintf(w, "  [!] %s: FAIL — %s\n", res.Name, res.Detail)
	}
}
