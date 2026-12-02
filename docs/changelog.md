---
layout: doc
title: "Changelog"
description: "Every notable change to Mirage, round by round, following Keep a Changelog."
category: project
order: 2
source: CHANGELOG.md
---
All notable changes to Mirage are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/). Dates are UTC.

## [0.5.0] - 2026-12-02

### Added — the beginner wizard: `mirage init` is now a guided setup

The one question that decides everything else: **"Where does your site
live?"** — Cloudflare, WordPress (shared hosting), nginx or your own
server, Apache or cPanel, Vercel or Netlify, or "I don't know". Each
answer walks a checklist written for someone who has never opened a
terminal, with a live **Test it** check at every step that can have one.

- **Every file change is backup-first, diffed, ledgered, undoable.** The
  wizard writes `mirage.yaml`, per-stack snippets under
  `mirage-generated/` (nginx location blocks, `.htaccess` rules,
  `wrangler.toml`), a state file, and numbered backups; `mirage init
  --undo` walks the ledger backwards one change at a time, and the
  ledger is printed on completion. 13 wizard tests, 3 CLI tests.
- **The 7-day LOOK lock.** The wizard sets `enforcement.armed_after` a
  week out; `config.Validate` refuses enforcement before that date
  (fail closed at boot, with the countdown in the message). `mirage
  doctor` reports "enforcement unlocks in N day(s)" as a promise kept.
  "You are in LOOK (Watch) mode. Mirage is watching. Nothing is blocked
  yet."
- **Cloudflare path**: a DNS-on-Cloudflare check, the email-records
  warning before any nameserver move (MX records listed first), API
  token instructions with the exact dashboard path and its verification
  date (verified November 2026 — staleness visible, not silent), a
  generated `wrangler.toml`, the deploy commands, and the live decoy
  check (your site's decoy path must answer with Mirage's noindex
  header).
- **nginx path**: a generated snippet with the recommended
  proxy-everything location (Mirage must see whole sessions to score
  them) plus the per-decoy-path alternative with its weakness stated;
  the engine probe as Test it. **Apache path**: a generated
  `.htaccess` recipe with the mod_rewrite + mod_proxy requirements and
  the shared-hosting limit said plainly (no server access -> the
  Cloudflare path). **WordPress**: honest — the plugin is not built; it
  walks the Cloudflare path. **Vercel/Netlify**: honest — the edge
  middleware adapter is not built yet. **"I don't know"**: probes what
  a scout would see at the domain, in plain English, and recommends
  the next step.
- **The engine probe** (nginx/Apache/unknown stacks): one decoy-path
  request through the full decision path with the operator's actual
  configuration — the same wiring `serve` uses, started and stopped
  properly, on a memory store — asserting the origin is untouched, the
  decoy answered, and the event landed where the console reads it.
- **`mirage doctor`** gains two checks: the wizard state (stack, steps,
  ledger size, the undo hint) and the enforce-lock countdown.

### The LLM analyst contract, made testable

The providers guide and the example configuration now carry the
prominent note: the analyst is advisory, post-enforcement, never
per-request, never in the decide path (I3). And the note is pinned by
a CI assert (`internal/service/llm_request_path_test.go`): a real
LLM connector wired against a counting endpoint receives **zero calls
from twenty clean requests** and **exactly one call after one ban** —
if a request could ever reach the analyst, the build fails.

## [0.4.2] - 2026-11-30

### Security — and a lesson about unpushed work

- **A `dashboard_token` still carrying the example file's `CHANGE-ME`
  marker now fails closed at boot.** Copying `mirage.example.yaml` and
  forgetting the one required edit used to boot a serve whose dashboard
  was guarded by a string public in the repository — a known password.
  `config.Validate` rejects it alongside the empty-token check; two
  tests pin it. Provenance note: this fix was authored in the v0.3.2
  round, whose commit was lost to a sandbox recycle before it could be
  pushed (the recycle kept the repo, but not unpushed commits). It is
  rebuilt here and re-pinned; v0.4.0 and v0.4.1 binaries carry the gap.

### Added — the decision-model bench and the LLM log reviewer
(restored from the same lost round, now alongside the v0.4.0 surfaces)

- **`tools/bench_model.py`**: score any candidate decision model
  against the engine on the golden vectors — request-level agreement,
  verdict confusion matrix, over-ban/under-ban counts, first
  divergences, non-zero exit below 100% (a gate, not a scoreboard).
  Self-tests at 100% via `--reference`; `examples/models/` documents
  the candidate contract with the reference wrapper and a deliberately
  weak random model. This is the sanctioned place for an LLM as a
  *decision maker*: offline, against labeled traffic — the decide loop
  stays deterministic.
- **`examples/llm-reviewer/`**: the on-demand LLM surface — reads
  `/api/events`, groups sessions, asks an OpenAI-compatible endpoint
  for operator triage. Read-only by construction (GETs + one LLM POST,
  no write endpoint). The pipeline runs end to end under `--mock-llm`
  against a live serve (`tools/test_llm_reviewer.sh`).
- **CI**: the fuzz job gains the bench self-test and the reviewer
  end-to-end step. The agent guide documents both surfaces; together
  with `connectors.llm` (post-ban analyst) and the providers guide,
  the LLM integration story is now: bench offline, analyze post-ban,
  review on demand — and never in the request path.

## [0.4.1] - 2026-11-30

### Fixed — 2026-11-30 (the one-in-N CI flake: the edge watchdog vs the
race detector)

The first CI run of the v0.4.0 tree failed once in `internal/edge`:
`TestConcurrentRequestsThroughOneEdge` asserted the origin saw exactly
the 96 ordinary pages, and it saw 97 — under `-race` on a loaded runner
one cold decide took 5.26 ms against the watchdog's 5 ms wall-clock
budget, failed open exactly as I1 demands, and that one decoy-destined
request landed on the origin. The re-run passed: one-in-N flakiness. The
root cause was the test, not the code — the watchdog did its job; the
test coupled an exact-count assertion to a budget its subject
(concurrency safety, decoy routing) was never about.

- The edge watchdog's budget is injectable now (`edge.Options.DecideBudget`);
  the default remains the protocol's 5 ms, and production never sets it.
- The concurrency test decouples: a generous budget plus one warm-up decoy
  request that pays the cold path (first session, first render, first
  client dial) before the burst measures steady state.
- The watchdog itself — pinned nowhere before — gets its own test:
  `TestEdgeWatchdogFailsOpenOnOverrun` runs with a 1 ns budget, which
  every real decide overruns deterministically, and asserts the request
  passes to the origin with the verdict discarded.

No production behavior changed; the v0.4.0 binaries carry no defect
from this — it was test nondeterminism. v0.4.1 also carries the npm
git-URL install fixes that landed after the v0.4.0 tag (documented in
the [0.4.0] notes above): the working one-command npm path is the one
in this release, not in the v0.4.0 tree.

## [0.4.0] - 2026-11-30

### Added — 2026-11-30 (one-command round: the LLM analyst, installers,
self-upgrade, provenance)

Four parallel streams (Go core, packaging, docs, CI), merged and gated
together.

- **The LLM analyst connector** (`connectors.llm`, the fifth connector):
  after a ban is applied or revoked, Mirage POSTs a compact enforcement
  event to an OpenAI-compatible `POST {base}/chat/completions` endpoint —
  OpenAI, Anthropic, Gemini, Groq, Mistral, OpenRouter, Ollama (loopback,
  keyless) or any custom base URL — and logs the model's short summary
  for the operator on duty. Never in the request path (I3), never touches
  a verdict, fail-open; the key lives only in an environment variable
  (I11). The free tiers (Groq, AI Studio, Mistral, OpenRouter `:free`,
  local Ollama) are documented end to end on the new
  [providers guide](https://namandhakad712.github.io/Mirage/guide/providers.html).
  12 connector tests, 11 config cases, a doctor check, annotated example
  config.
- **One-command installs.** `npm install -g
  github:namandhakad712/Mirage` now installs everything — the engine
  plus the `mirage` CLI: the root package links the command shim and its
  postinstall downloads the platform binary from GitHub Releases,
  SHA-256-verified, into `~/.mirage/bin` (registry installs of the engine
  package stay script-free — the postinstall is a no-op when the
  installer file is absent, and the shim says what it does when lifecycle
  scripts are blocked). `curl -fsSL
  https://raw.githubusercontent.com/namandhakad712/Mirage/main/tools/install.sh
  | bash` does the same with no npm at all (linux/darwin, amd64/arm64,
  `~/.local/bin`, the exact `export PATH` line printed when needed — no
  shell config is ever edited). The `@mirage-shield/mirage` installer
  package is publish-ready (registry publish pending credentials); its
  12 tests run offline against a mock release server, and install.sh was
  verified end to end against a local mirror and against the live
  releases API.
- **`mirage upgrade`**: self-update — resolves the latest release,
  SHA-256-verifies against `checksums-sha256.txt`, atomically replaces
  the running executable; `--dry-run`; dev builds refuse with pointers;
  `MIRAGE_UPGRADE_BASE` for testing; optional `GITHUB_TOKEN` forwarded,
  never logged. 15 tests. Nothing updates silently.
- **Release pipeline fixed.** The last three release runs (v0.2.0,
  v0.3.0, v0.3.1) failed at the create step — the releases had been
  created manually right after tagging, so `gh release create` hit
  "release already exists". The step is now idempotent (view →
  upload `--clobber`, else create) and the asset naming is aligned with
  the published releases (`mirage-vX.Y.Z-os-arch`, `checksums-sha256.txt`).
- **bundle-update workflow**: weekly npm-registry check of the one
  vendored asset (GSAP 3.13.0; latest is 3.15.1) — a newer release opens
  a PR carrying the license-banner-verified file; CI stays the gate, a
  human merges.
- **Provenance page**: the straight answer to "is this a bundle of other
  packages?" — 2 direct Go dependencies (yaml.v3, pure-Go SQLite), zero
  runtime dependencies in the npm, Python and worker packages, one
  vendored asset (GSAP, docs animation only), the counted lines of
  original code, and the audit commands to re-verify every number.
- **Decision models page**: SIGNALS v1.1.1 readiness in one place —
  three implementations plus the playground, 27 cases / 100 requests,
  the 720-request fuzz corpus over four seeds, CI-enforced.
- **CI**: a fifth job runs the installer package's offline test suite;
  `make check` now covers it locally (`installer-test`).
- **npm git-URL install hardened and completed**: a global `npm i -g
  github:…` passes its config down to `prepare` as environment variables —
  the inherited `npm_config_global=true` made the worker's inner `npm
  install` a no-op global install (no local `node_modules`), and a bare
  `npx tsc` in that context resolves to the unrelated `tsc` registry
  package instead of TypeScript. prepare now forces
  `npm_config_global=false npm install --include=dev`, and the worker
  build invokes the local TypeScript compiler directly. The deeper bug:
  the root `files` whitelist excluded `packages/npm-installer`, and npm
  packs git-URL dependencies honoring `files` — the installed package had
  no bin to link, so the `mirage` command never appeared. The whitelist
  now ships the shim and the installer, and postinstall acts only on
  explicit global installs (project installs of the engine library stay
  download-free and silent; the shim self-serves on first run). Verified
  end to end from a clean prefix against the live repository. The worker
  package metadata is bumped to 0.4.0 alongside the root. The verified npm
  path is project-local (`npm install github:…` + `npx mirage …`, the
  shim self-serves the binary) and is CI-gated end to end by a dedicated
  job on the exact pushed commit; a global `-g` git-URL install currently
  fails inside npm itself (ENOTDIR/EUSAGE on scoped git dependencies,
  npm 10.8/11.x) and is documented as such — the registry tarball of
  @mirage-shield/mirage installs globally without that npm bug.
- **Docs accuracy**: hub tables (guide, reference) list the new pages;
  golden-vector counts corrected to 27/100 everywhere (one README spot
  said 74); `spec/SIGNALS.md` v1.1.1 in the llms.txt header; `mirage
  upgrade` in the CLI reference and repository layout; the fifth
  connector everywhere connectors are enumerated; CITATION.cff bumped
  to 0.4.0; install.sh forwards an optional `GITHUB_TOKEN` for
  rate-limited environments.

## [0.3.1] - 2026-11-29

### Fixed — 2026-11-29 (audit round: two hostile audits, four engine
divergences, SIGNALS erratum to v1.1.1)

Two delegated auditors — a hostile security/design red-team and a
docs-accuracy re-execution of every documented command — against the
v0.3.0 tree. Every finding below was reproduced before fixing.

- **Stale signal windows (TS + Python)**: windows were pruned only when
  the current request contributed to them, so a session that rotated
  UAs and then went quiet for 300 s kept its stale entries — and the
  next scanner hit turned `throttle` into a **`ban`** (stale
  `ua_rotation` pushed 45 to 65). The shipped Worker 403ed traffic the
  core would only 429. SIGNALS §7 ("pruned after every request") is now
  implemented as written. Pinned by v24/v25. Found live by the fuzz
  harness on seeds the single-seed CI gate never ran — the gate now
  runs four seeds.
- **Protected-route matching (TS + Python + the generator's reference
  engine)**: non-slash entries were prefix-matched
  (`/wp-login.php/extra` "protected"), contradicting §3.3's "exact" and
  the documented `config.IsProtected` semantics. SIGNALS v1.1.1 §3.3
  now states the rule the vectors relied on: an entry ending in `/` is
  a directory prefix; anything else matches only itself. Pinned by v26.
- **`no_cookie_persistence` gating (TS + Python)**: a cookie presented
  on the current request wrongly suppressed the signal; §6.3 reads the
  session's history *before* this request's cookie is recorded. Pinned
  by v27.
- **Golden vectors v24–v27** (27 cases / 100 requests): stale-UA
  window, stale-enumeration window, protected-route extension,
  cookie-present gate — all hand-computed, all five engines exact.
- **The embed chain now fails closed**: an unreadable (EACCES) operator
  override no longer silently reverts to the embedded release defaults
  — for a security control that is the worst silent failure there is —
  and a partial `data/` directory (some lists local, some snapshot) is
  a boot error naming both sides. Verified with the real binary.
- **Docs drift (25 findings)**: the README/install Python snippets did
  not run (wrong call shape), stale vector counts in three pages,
  exit-code 2 documented as 1, "mirrored and scored" for loopback
  (never scored, I6), a second "instantly" kill-switch claim, Tor/VPN
  "tagged not banned" claimed with no implementation behind it (now an
  explicit known limit), reason-plain-English rendering attributed to
  the API (it is the playground's), `make check` described as covering
  every CI job (it covers the Go jobs; five CI jobs exist), the
  playground's embedded corpus had lost a slash in every `http://` UA
  (link-escape bug — now round-trip-verified against the spec file),
  and the worker's npm metadata was still v0.2.0. The Worker's
  `header_count` Host undercount is now a documented adapter reduction
  instead of an overstated comment.
- **CI hardening**: the worker job now fails on committed `dist/`
  drift (rebuild must reproduce it byte-for-byte), and the fuzz job
  runs four seeds.

## [0.3.0] - 2026-11-29

### Added — 2026-11-29 (swarm round: Python port, fuzz agreement, usability)

- **Python engine package** `mirage-shield-engine`:
  `pip install git+https://github.com/namandhakad712/Mirage#subdirectory=packages/mirage-python`
  — the SIGNALS v1.1.0 decision engine as a library, zero runtime
  dependencies, Python 3.9+, held to the same golden-vector bar (23
  cases / 74 requests exact). Verified end-to-end from a fresh venv
  install. Built by a delegated subagent against the normative spec and
  the TypeScript reference, then re-verified independently.
- **Cross-engine fuzz harness** (`make fuzz`): a 720-request seeded
  random corpus replayed through the Go, TypeScript and Python engines;
  verdict, cumulative score, signal order and reason code must be
  identical on every request. Runs in CI as its own job. It found a real
  divergence on its first run (see the trailing-slash fix below) — the
  point of the gate.
- **Golden vectors v21–v23** (23 cases, 74 requests): libcurl
  substring matching (v21), the protected-route cap that never promotes
  (v22), and trailing-slash normalization with exact decoy matching
  (v23). Hand-computed; all four implementations pinned.
- **`go install` is self-contained**: the rule lists, decoy catalog and
  golden vectors are embedded in the binary (go:embed at the repository
  root) with disk-first, snapshot-fallback reads. Verified from a bare
  directory with no checkout: `doctor` 6/6, `replay` 23/23. Operator
  overrides on disk always win.
- **systemd unit** `mirage.service` (verified with
  `systemd-analyze verify`): unprivileged user, loopback-only
  listeners, `ProtectSystem=strict`, documented on the install page.
- **Usability pass** from a live first-time-operator walkthrough by a
  delegated subagent (13 findings, all real, each with a file:line):
  quickstart's broken token one-liner, duplicated `-h` output, the
  kill-switch "immediately" claim, `make check` on the install path,
  CLI exit codes, and the doubled path in the missing-config error are
  all fixed; the README gained a run-it block.

### Fixed — 2026-11-29 (three inter-implementation divergences, all spec-pinned)

- **`tooling_curl` matching**: the spec's "matches `curl/`" is a
  substring, like every other UA matcher in section 4 — `libcurl/8.5.0`
  counts. The Go core and the playground matched prefix-only. Pinned by
  v21.
- **Protected-route cap**: a cap never promotes. An observe on a
  protected route stays observe — the Go core and the playground were
  promoting it to tag, inflating innocent login-page visitors. Pinned by
  v22.
- **Trailing-slash normalization**: section 3 has no slash-stripping
  step and section 3.3 matches decoy and protected lists exactly on the
  normalized path. The Go core and the playground dropped the slash,
  over-matching decoy routes (`/.env/` served a decoy). Found by the
  fuzz harness on its first run; pinned by v23.

## [0.2.0] - 2026-11-29

### Added — 2026-11-29 (install + visual system round)

- **`go install` works**: the Go module path is now the real repository
  path (`github.com/namandhakad712/Mirage`), so
  `go install github.com/namandhakad712/Mirage/cmd/mirage@latest`
  installs the CLI from the public tag. Verified against the proxy.
- **npm package** `@mirage-shield/engine` — the SIGNALS v1.1.0 decision
  engine as a library, installable straight from the repository:
  `npm install github:namandhakad712/Mirage`. The built `dist/` ships in
  the tree so the package works with install scripts blocked (npm 11
  default), and emits `.d.ts` declarations. Verified end-to-end:
  fresh project, scripts-blocked tarball install, engine imported in
  Node ESM, hand-computed vector expectations reproduced exactly
  (decoy_route 25 on `/.env`; ban 65 on the lead follow-up).
- **Install page** (deploy section): one-liners for Go, npm and the
  Cloudflare Worker, the from-source path, and what is deliberately
  not shipped (no Docker image — never built unverified).
- **README visual system**: badges, a decision-path diagram, the signal
  table, the demo GIF of the playground and a real console screenshot,
  install one-liners and the citation section.
- **Playground score meter**: the ladder panel now draws a threshold
  strip (15/25/40/60 on a 0-90+ scale) with the request score filled
  and the session cumulative marked — parity unchanged (20/20 cases,
  68/68 requests exact).

### Changed — 2026-11-29 (breaking)

- **Go module path renamed** `github.com/mirage-shield/mirage` →
  `github.com/namandhakad712/Mirage` so the module resolves from the
  repository that actually serves it. Breaking for anyone importing
  the old vanity path (which the public proxy could never serve).
- Worker `dist/` is committed (was gitignored) and the build emits
  declarations; relative imports carry `.js` specifiers so the emitted
  ES modules load in plain Node, not only under bundlers.

### Added — 2026-11-29 (critics review + paper + design system round)

- **Technical whitepaper** (9 pages, PDF): threat model, the decision
  path with all eleven signals and the verdict ladder, the fifteen
  invariants, the two-port implementation, an honest evaluation
  (including what it does not show), related work from Berferd to
  Cloudflare's AI Labyrinth, and plain limitations. Verified by the
  pdf-skill QA chain (fonts, TOC links, page sizes, punctuation) and
  page-by-page visual review. Served at
  `/assets/paper/mirage-whitepaper.pdf`; the [Paper page]({{ site.baseurl }}/paper.html)
  carries the abstract, the section map and the BibTeX record.
- **`CITATION.cff`** at the repository root: GitHub's "Cite this
  repository" surface, pointing at the whitepaper.
- **Design System page** (docs/design-system.md): the site's own tokens
  with real values (both themes), the checked WCAG AA guarantees, type
  scale, components, motion rules (WebGL hero, GSAP entrance, reduced
  motion, no-JS completeness) and the dependency policy.
- **Landing motion**: entrance and scroll reveals driven by
  **vendored GSAP** (unmodified `gsap@3.13.0` dist under
  `assets/js/vendor/`, license banner intact — the site loads nothing
  from third parties). Content stays fully visible without JS or under
  reduced motion; the raw-WebGL hero (R7) is unchanged.

### Fixed — 2026-11-29 (from the critics review: 0 P0, 8 P1, 4 P2)

- Mobile hamburger opened two overlapping menus on doc pages and the
  state desynced; now one menu (drawer on doc pages, dropdown
  elsewhere), Escape closes whichever is open, `aria-expanded` tracks
  the real one.
- Quickstart claimed "nothing has been released yet" while v0.1.0 was
  tagged; the paragraph now names the release and scopes only the
  console round as unreleased.
- Landing "Deterministic scoring" chip was mislabeled I2 (I2 is "never
  in the asset path"); chip removed. "Same signals, same vectors, same
  verdicts" overclaimed beyond vector coverage; scoped to the exact
  parity statement the playground already makes.
- Guide index said "ten pages" and its table omitted the Console page;
  now eleven, with the row. Playground unreachable from the front
  door; now in the header nav and the landing's start-reading actions.
- Light-theme accent failed WCAG AA on prose links (3.52:1) — now
  #0a7a70 (4.9:1); `--faint` small-type roles failed in both themes —
  now #74889f dark / #5f7089 light.
- `<title>` rendered "Mirage · Mirage" on the landing; hero.css now
  loads only on full-page layouts; simulator.css loads from the head
  via a front-matter flag instead of mid-body; two jammed CSS rules
  split; the Atom feed now includes the unreleased round (dated by
  its own Added heading) and strips code markup from summaries.

### Added — 2026-11-28 (operator console round)

- **The operator console** (`/console` on the dashboard listener): a
  single-page, zero-dependency app embedded in the `mirage` binary via
  `go:embed` — no CDN, no external fetches. Status line (mode badge,
  uptime, sessions, queue, connector health), the overview card
  (recent-window verdict ladder, hottest signals, honeytoken alert,
  top clients), a live decision feed, session summaries, and active
  bans with two-click, idempotent reversal. The shell serves
  tokenless (it carries no data); every number arrives through the
  token-guarded API. All dynamic content renders via `textContent` —
  no injection surface.
- **`/api/overview`**: the recent-window fold (newest 500 stored
  events) — verdict counts, signal frequencies, per-client leaderboard
  with peak scores, decoy routes, honeytoken uses. Bounded by design;
  empty shapes stay `{}`/`[]`, never null.
- **Console tests**: the fold's exact arithmetic on the attack ladder
  (verdicts, honeytoken count, deterministic signal order, peak score),
  the shell's content types and hardening headers, the closed route
  list (unmatched subpaths 403/404), method discipline, and the
  no-token-leak rule.
- Docs: a full [Operator Console guide page]({{ site.baseurl }}/guide/console.html)
  with live screenshots; guide order updated.

## [0.1.0] - 2026-11-28

First tagged release. Ships the Go core, the `mirage` CLI, the
Cloudflare Worker port and the documentation site — including the
interactive verdict playground (`/playground.html`): a spec-exact,
zero-dependency, client-side simulator of the decision engine whose
parity against all 20 golden-vector cases (68 requests, exact) is
enforced in CI. Release binaries —
static builds for linux (amd64, arm64), macOS (amd64, arm64) and
Windows (amd64), each with the version and commit stamped into
`mirage version`, plus a SHA-256 checksums file — are attached to the
GitHub release by `.github/workflows/release.yml`, which refuses to
publish unless the full `make check` gate is green.

### Added — 2026-11-27 (docs-site elevation round)

- **Docs-site elevation round** (visual + content + machine surface):
  - Bespoke WebGL hero on the landing page — the layered mirage diamond as
    a rotating wireframe octahedron with an inner faceted core and a soft
    round-sprite dust field (`hero.js`, zero dependencies, ~12 KB):
    theme-aware via CSS tokens, `prefers-reduced-motion` renders a single
    static frame, WebGL loss/absence falls back to a static CSS diamond,
    and the RAF loop pauses when the tab is hidden or the hero is
    off-screen.
  - Client-side search — deterministic build-time index
    (`tools/build_search.py` → `search.json`, 31 pages / 288 sections,
    anchor ids byte-verified against the rendered site): Cmd/Ctrl+K and
    `/` dialog, ARIA combobox pattern, full keyboard navigation, grouped
    results with match highlighting, silent self-disable if the index
    cannot be fetched.
  - Design-system deep pass: tokenized type scale, prose/code/table craft
    (sticky header row, scrollable tables with no mid-word chip breaks),
    `.callout` note/warning/danger system, unified focus-visible rings,
    print theme — with computed WCAG-AA contrast for every text token
    pair in both themes.
  - Machine surface: OpenGraph/Twitter meta, `jekyll-sitemap` (inside the
    Pages build allowlist — zero new gems), `robots.txt`, deterministic
    PIL-generated favicon set + 1200x630 OG image
    (`tools/gen_site_assets.py`, byte-identical on re-run).
  - Hand-authored theme-aware SVG figures: the decision-path lifecycle
    (architecture guide) and the verdict ladder with exact spec thresholds
    (verdicts guide).
  - Code-verified accuracy pass over every guide/reference/deploy page:
    honest `serve`/`init` walkthroughs (required flags, dashboard on
    `--dashboard-addr` 127.0.0.1:8090, loopback-never-scored demo
    corrected), queue drop semantics unified (core drops the newest
    event on the hot path, the Worker ring drops the oldest — the drop
    counter is public), the honeytoken TOKEN formula pinned canonically
    in the DECOY-CATALOG spec and mirrored verbatim, license scoping
    (AGPL-3.0 core · Apache-2.0 worker), and an editorial note marking
    the historical design record where it predates the shipped
    implementation.

### Added — 2026-11-26 (server + docs-site round)

- **Go edge middleware (`internal/edge`)**: the in-process HTTP adapter —
  request extraction mirroring the Worker byte for byte (raw path, header
  count including Host, cookie presence, `ClientIPFrom` trusted-proxy walk
  per I6), decision application (pass / serve_decoy with the persona
  render / 429 + `Retry-After: 30` / plain 403), a defensive wall-clock
  fail-open guard around `Decide` on top of the service's own budget
  checks (I1), panic recovery on the decision and decoy paths, and strict
  response hygiene: zero Mirage-identifying headers, ever (ADR-0001).
  15 test groups green under `-race`, including the mode matrix, the I6
  walk table, concurrency, and real-server header-set assertions.
- **The `mirage` CLI (`cmd/mirage`)**: `serve` (composes the full stack
  into the edge middleware in front of a reverse proxy; loopback-enforced,
  token-guarded dashboard; SIGINT/SIGTERM graceful shutdown), `doctor`
  (six pre-flight checks: config, engine data files, catalog, store
  round-trip, connector `*_env` resolution without leaking values, kill
  switch), `posture` (mode, budgets, routes, ranges, connectors, plus
  footgun warnings), `init` (validated starter config with a crypto/rand
  dashboard token), `replay` (the golden vectors through the fully
  composed service — 20/20 cases, 68/68 requests, first-diff reporting)
  and `version` (spec/protocol versions, ldflags-stamped git identity).
  `doctor`, `posture` and `replay` emit `--json` machine output. 36 tests
  green under `-race`; live smoke: init -> doctor 6/6 -> replay 20/20 ->
  serve with real decoy serving and dashboard auth.
- **Hosted documentation site** (GitHub Pages, Actions build with the same
  Jekyll engine Pages runs natively): a custom design system (dark default
  + light toggle, CSS custom-property tokens, sticky sidebar navigation,
  right-rail table of contents, copy-button code blocks, verdict-ladder
  visual, print-safe typography — no frameworks, no plugins, no remote
  themes), a landing page, the 11-page guide, the reference shelf
  (complete config key tables, CLI reference), the agent surface, and
  synced mirrors of the normative specs and data files.
- **Machine-readable documentation surface**: `/llms.txt` (curated index),
  `/llms-full.txt` (flattened full text) and `/docs.json` (structured
  manifest) — generated deterministically from the navigation and page
  front matter, never hand-maintained.
- **Site tooling**: `tools/sync_site_docs.py` (regenerates the spec/data
  mirrors and the machine manifests; `--check` mode is a CI gate) and
  `tools/check_site.py` (structural integrity: front matter, layout
  references, navigation completeness, every internal link target, Liquid
  safety, manifest consistency, docs slop scan). `make site-sync` /
  `make site-check` expose both.
- **CI**: a `docs` job (sync gate + integrity gate + the same
  `actions/jekyll-build-pages` build the deploy uses) and a `pages`
  workflow (gated build, artifact upload, `deploy-pages`); a deploy
  failure never takes the previous site release down.
- **Worker response hygiene (ADR-0001 fix)**: the Worker no longer stamps
  `X-Mirage-Ban-Ttl` (it both fingerprinted Mirage and handed attackers
  the exact retry moment) or `Cache-Control: no-store` on throttle/ban —
  its header set now matches the Go edge byte for byte, and the tests
  assert the absence of any `X-Mirage-*` header on every action.
- Deploy guides updated to the shipped reality: the quickstart now walks
  `mirage init`/`doctor`/`posture`/`serve` (with the loopback-never-scored
  caveat), and the README status section reflects the complete system.

### Added — 2026-11-26 (build/docs round)

- Build layer: a root `Makefile` with the full gate set — `help` (default),
  `fmt`/`fmt-check`, `vet`, `build`, `test` (`-race`), `vectors` (the
  golden-vector cross-check), `slop` (a word-boundary, case-sensitive grep
  gate over `*.go`, `*.ts`, `*.mjs`, `*.sh` and the `Makefile` itself for
  unfinished-work markers, with the decoy-template slot word allowed only
  in the renderers that own it), `check` (every gate CI runs) and `clean`
  (never touches `mirage.db` or dotfiles). `worker-build`/`worker-test`
  add the worker suite behind an explicit needs-network note.
- CI (`.github/workflows/ci.yml`): two jobs on every push to `main`, every
  pull request and manual dispatch — the `go` job (setup-go from
  `go.mod`, then `make fmt-check vet build test vectors slop`) and the
  `worker` job (setup-node 20 with the npm cache, then `npm ci`, `npm run
  build`, `npm test` in `packages/mirage-worker`).
- `mirage.example.yaml`: the complete annotated config surface of
  `internal/config` — every key with default, bound and rationale, the
  mode table inline, the loopback dashboard-token requirement, and the
  connector blocks with secrets resolved from `*_env` environment
  variables only.
- Deploy guides: `docs/deploy/quickstart.md` (zero to verified build with
  today's honest status), `docs/deploy/nginx.md` (transparent-proxy
  topology, `X-Forwarded-For`/`trusted_proxies` (I6), the deny map,
  the fail-open contract (I1)) and `docs/deploy/cloudflare-worker.md`
  (build, `wrangler.toml`, deploy, secrets, shared-data regeneration,
  fail-open semantics).
- `docs/vendor-notes.md`: the pinned CrowdSec LAPI surface, the Cloudflare
  access-rules API, the webhook receiver contract with the
  `X-Mirage-Signature` (hex HMAC-SHA256 over the raw body) verification
  recipe, and the shared retry envelope.
- Policy files: `SECURITY.md` (private vulnerability reporting, `mrg_`
  honeytoken namespace, reserved hosts/ranges, supported = `main` only),
  `CONTRIBUTING.md` (dev setup, the spec-first rule, render parity, the
  zero-slop rule, commit/branch style, the license split), `CODEOWNERS`
  and a PR checklist template.
- README: architecture overview (packages table), connectors table, CI
  badge, quickstart pointer and an honest status section — server binary
  and Go edge middleware remain in development.

### Fixed — 2026-11-26 (render-parity round)

- `{% raw %}{{SEED:*}}{% endraw %}` derivation is now per-spec-string occurrence-counted:
  the material is `sha256(session_key + ":" + entry_id + ":seed:" +
  spec + ":" + k)` where `k` is the k-th occurrence of that spec in the
  body, so two identical placeholders never collide while the formula
  stays identical across engines. Pinned byte-for-byte by the new
  cross-engine fixture `spec/golden-vectors/renders.json` (every catalog
  entry rendered for two fixed sessions), consumed by BOTH the Go suite
  (`internal/decoy/render_golden_test.go`) and the worker suite
  (`packages/mirage-worker/test/render.golden.test.ts`); CI fails on any
  divergence.
- `{% raw %}{{SEED:N_UPPER}}{% endraw %}` alphabet is 36 chars (A-Z0-9) in both engines —
  the TypeScript renderer previously used 26 letters and produced
  different bytes from Go for the same session (caught by the golden
  fixture, fixed before release).
- `{% raw %}{{SEED:N_HEX}}{% endraw %}` now slices the digest directly (N ≤ 64) and
  `{% raw %}{{SEED:N_B64}}{% endraw %}` is unpadded standard base64 derived from 3N/4 digest
  bytes (N must be a multiple of 4), matching Go exactly.
- Spec canon updated: `spec/DECOY-CATALOG.md` §4 now states the exact
  seed material, the three SEED formats and the golden-fixture pin.

### Added — 2026-11-26 (engine round)

- Decision engine (`internal/detect`): SIGNALS v1.1.0 in code — all 11
  signals, the verdict ladder with the protected-route cap and the
  honeytoken exception, the three gating rules, session state and
  expiry. Golden-vector suite replays all 20 cases / 68 requests with
  20/20 case and 68/68 request parity against the hand-computed
  expectations.
- Decoy data layer (`internal/decoy`): strict catalog loader with
  reserved-value validation, deterministic renderer (seeded
  placeholders, honeytoken minting, noindex set, size cap with UTF-8
  boundary), and the pollution suite (secret-scanner patterns,
  no-real-domain and inert-body checks over the rendered catalog).
- Cloudflare Worker port (`packages/mirage-worker`): zero-runtime-dep
  TypeScript engine (synchronous sha256), fail-open handler honoring
  the adapter protocol (hard deadline, reserved decision), built-in
  data generated from the shared spec files, vitest suite with full
  golden-vector parity.

### Added — 2026-11-26 (core round)

- Go module `github.com/namandhakad712/Mirage` and `internal/model`: the
  shared decision types, fail-open semantics, session key
  `sha256(ip)[:32]`, the right-to-left trusted-proxy client-IP walk with
  malformed-hop skipping and peer fallback, never-scored / never-banned
  ranges (loopback, RFC 1918, CGNAT, link-local, TEST-NET), and the
  reason-text sanitizer.
- `internal/config`: strict YAML loading with fail-closed unknown-key
  rejection, all policy thresholds and protected routes, loopback
  dashboard token requirement, mode validation (look | tripwires |
  protect).
- `internal/store`: SQLite (WAL) and in-memory session stores behind one
  interface, versioned schema with safe migration, session state with
  30-minute expiry reset.
- `internal/events`: bounded drop-oldest event queue with a drainable
  snapshot for the dashboard.
- `internal/enforce`: verdict gatekeeper — tag always allowed, throttle
  and ban gated behind the kill switch and per-verdict budgets; budgets
  never fail-open a hard verdict's proof chain (honeytoken_use).
- `internal/connectors`: denyfile (source-suffix lines), webhook with
  HMAC-SHA256 signing and replay guard, CrowdSec LAPI decision pull,
  Cloudflare firewall-rule adapter, all behind one retry envelope
  (bounded attempts, exponential backoff with jitter, 429 Retry-After
  honored); every connector is fail-open by design and tested to be.

- Normative signal specification v1.1.0 (`spec/SIGNALS.md`): 11 signals
  with fixed weights, classes and reason codes; the verdict ladder
  (observe / tag / decoy_route / throttle / ban) with the protected-route
  cap and the honeytoken exception; the three gating rules (curl, UA
  rotation, cookie persistence); session state, expiry and scoring
  semantics; five normative worked examples.
- Adapter protocol v1 (`spec/ADAPTER-PROTOCOL.md`): DecisionRequest /
  Decision / Event shapes, hard deadlines, the reserved fail-open decision,
  and six conformance requirements.
- Decoy catalog spec v1 (`spec/DECOY-CATALOG.md`) plus the catalog itself
  (`spec/decoy-catalog/catalog.yaml`): three personas, six entries,
  inert-body templates, seeded placeholders, honeytoken minting, and the
  pollution suite definition.
- Shared data files used verbatim by every implementation
  (`data/scanner-paths.txt`, `ua-suspicious.txt`, `ua-verified-bots.txt`,
  `reserved-hosts.txt`, `token-formats.md`, `reason-texts.txt`).
- Golden vectors: 20 cases, 68 requests (`spec/golden-vectors/`),
  hand-computed derivations (`HAND-COMPUTED.md`) cross-checked by an
  independent reference engine (`tools/gen_vectors.py`) that refuses to
  emit on any disagreement. Vector canon decisions recorded (ungating set,
  tie-breaks, unknown-path exclusion, decoy serving semantics).
- Spec amendment during vector cross-check: throttle now escalates on the
  request's own score only (history never escalates past tag).

### Added — 2026-11-26 (foundation round)

- Project constitution: fifteen invariants with test hooks
  (`docs/invariants.md`), the charter (`docs/charter.md`) covering scope,
  ethics and the no-pollution rules, the claims policy
  (`docs/claims-policy.md`), and Known Limits written first
  (`docs/known-limits.md`).
- Licensing split: AGPL-3.0 for the Go core, Apache-2.0 for adapters, SDKs
  and the Cloudflare Worker (`LICENSE`, `packages/mirage-worker/LICENSE`).
- Full production design document reproduced for the record
  (`docs/design/MIRAGE-DESIGN.md`).
- Repository skeleton and README.

[Unreleased]: https://github.com/namandhakad712/Mirage/commits/main
