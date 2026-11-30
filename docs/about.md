---
layout: doc
title: "About"
description: "What Mirage is, what runs today, and where the repository's honest status line stands — the README, unedited."
category: project
order: 1
source: README.md
---
<p align="center">
  <img src="https://raw.githubusercontent.com/namandhakad712/Mirage/main/docs/assets/img/mark.svg" width="84" alt="The Mirage mark — nested teal diamonds">
</p>

<h1 align="center">Mirage</h1>

<p align="center">
  <strong>Bait the machines. Protect the humans.</strong><br>
  Open-source tripwires and decoys that show you who is scanning your website
  and waste their time — set up in ten minutes, no security background needed.
</p>

<p align="center">
  <a href="https://github.com/namandhakad712/Mirage/actions/workflows/ci.yml"><img src="https://github.com/namandhakad712/Mirage/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/namandhakad712/Mirage/releases"><img src="https://img.shields.io/github/v/release/namandhakad712/Mirage?color=2ea88a&label=release" alt="release"></a>
  <img src="https://img.shields.io/badge/Go-1.23+-00ADD8?logo=go&logoColor=white" alt="Go 1.23+">
  <img src="https://img.shields.io/badge/npm-%40mirage--shield%2Fengine-CB3837?logo=npm&logoColor=white" alt="npm @mirage-shield/engine">
  <img src="https://img.shields.io/badge/pip-mirage--shield--engine-3776AB?logo=pypi&logoColor=white" alt="pip mirage-shield-engine">
  <img src="https://img.shields.io/badge/core-AGPL--3.0-3b4b6b" alt="core AGPL-3.0">
  <img src="https://img.shields.io/badge/worker%20%2B%20engine-Apache--2.0-3b4b6b" alt="worker Apache-2.0">
</p>

<p align="center">
  <a href="https://namandhakad712.github.io/Mirage/">Hosted docs</a> ·
  <a href="https://namandhakad712.github.io/Mirage/playground.html">Live playground</a> ·
  <a href="https://namandhakad712.github.io/Mirage/paper.html">Whitepaper</a> ·
  <a href="https://namandhakad712.github.io/Mirage/guide/getting-started.html">Guide</a>
</p>

---

**See it work** — the playground runs the real engine in your browser, and
the console below is a real `mirage serve` catching a seeded attack ladder
(scanner path → decoy served → lead followed → 30-minute ban):

| The verdict playground (score meter, live arithmetic) | The operator console (real decisions) |
| :---: | :---: |
| <img src="https://raw.githubusercontent.com/namandhakad712/Mirage/main/docs/assets/img/demo.gif" width="470" alt="A scanner request scored in the Mirage playground: the /.env path fires scanner_path (25), the verdict lands on decoy_route, and the score meter shows where the request sits against the ladder thresholds."> | <img src="https://raw.githubusercontent.com/namandhakad712/Mirage/main/docs/assets/img/console.png" width="470" alt="The Mirage operator console showing the live decision feed, the verdict ladder for the recent window, and an active ban with one-click reversal."> |

## Install

The two one-command paths — the CLI binary comes from GitHub Releases,
SHA-256-verified, and both say exactly where they put it:

```sh
# Everything in one command — the CLI binary (downloaded from GitHub Releases,
#    SHA-256-verified) + the engine + docs pointers
npm install -g github:namandhakad712/Mirage
# or, no npm at all:
curl -fsSL https://raw.githubusercontent.com/namandhakad712/Mirage/main/tools/install.sh | bash
```

Nothing here touches `PATH` behind your back. The shell installer puts the
binary in `~/.local/bin` (and prints the exact `export` line if that is not
on `PATH`). The npm path installs the engine library and links the
`mirage` command, which puts the verified binary in `~/.mirage/bin` — at
install time when npm runs the repo's installer (an `npm install` inside a
checkout does), and otherwise — lifecycle scripts blocked, or the registry
engine package, which ships no install script at all — on the first
`mirage` run: printed as it happens, refusable with
`MIRAGE_SKIP_DOWNLOAD=1`. The registry npm CLI package
`@mirage-shield/mirage` — the installer itself, publish-ready (publish is
pending credentials) — takes this same git-URL path today. `mirage
upgrade` (new in v0.4.0: self-update, SHA-256-verified, opt-in — nothing
updates silently) refreshes the binary in place.

Or take the four verified paths one piece at a time:

```sh
# 1. The Go CLI (transparent proxy + dashboard + console) — rule data
#    embedded, so the binary works from any directory, no checkout needed
go install github.com/namandhakad712/Mirage/cmd/mirage@latest

# 2. The decision engine as a Node/TS library (zero runtime deps, d.ts included)
npm install github:namandhakad712/Mirage

# 3. The same engine in Python (zero runtime deps)
pip install git+https://github.com/namandhakad712/Mirage#subdirectory=packages/mirage-python

# 4. The Cloudflare Worker (the edge port)
git clone https://github.com/namandhakad712/Mirage
cd Mirage/packages/mirage-worker && npm install && npm run build && npx wrangler deploy
```

From source: `git clone … && cd Mirage && make build` with a Go 1.23
toolchain. Release binaries with SHA-256 checksums live on the
[releases page](https://github.com/namandhakad712/Mirage/releases). Every
command above is documented — with what was actually verified — in the
[install guide](https://namandhakad712.github.io/Mirage/deploy/install.html).

**Then run it** — three commands to a first decision:

```sh
mirage init                                   # writes mirage.yaml with a generated token
mirage serve --config mirage.yaml --upstream http://127.0.0.1:9000
curl http://127.0.0.1:8080/.env               # your origin's answer, mirrored — loopback is never scored (I6)
```

The [quickstart](https://namandhakad712.github.io/Mirage/deploy/quickstart.html)
walks the whole path; the [console](https://namandhakad712.github.io/Mirage/guide/console.html)
is one browser tab away with that token.

The engine libraries in one glance — same vectors, same verdicts:

```js
import { Engine, defaultRules } from "@mirage-shield/engine";
const engine = new Engine(defaultRules());
engine.decide({ method: "GET", path: "/.env", clientIp: "203.0.113.7",
                userAgent: "Mozilla/5.0", headerCount: 8, hasCookie: false,
                tsMs: Date.now(), allowlisted: false });
// -> { verdict: "decoy_route", score: 25, signals: [scanner_path], … }
```

```python
from mirage_shield_engine import Engine, Request, default_rules

engine = Engine(default_rules())
engine.decide(Request(method="GET", path="/.env", client_ip="203.0.113.7",
                      user_agent="Mozilla/5.0", header_count=8, has_cookie=False,
                      ts_ms=1_780_000_000_000, allowlisted=False))
# -> Decision(verdict="decoy_route", score=25, signals=[scanner_path])
```

## What it is

- **Watch** — see who knocks: decoy hits, scanner paths, tool signatures,
  live in the token-guarded
  [operator console](https://namandhakad712.github.io/Mirage/guide/console.html)
  that ships inside the binary.
- **Tripwires** — decoy paths (`/.env`, `/.git/config`, fake panels, fake
  source maps) served to suspicious sessions only. Real traffic untouched.
- **Edge scoring** — per-request deterministic scoring inside your own edge
  (Go middleware, a Cloudflare Worker, or the npm engine).
- **Enforce** — short, reversible, budget-capped bans through connectors
  (CrowdSec, Cloudflare, deny-maps), off by default.

Each rung is useful alone and fully reversible. Moving up a rung is a
config change; moving down is deleting one line.

## What it is not

- It does **not** stop an attacker who goes straight for a real
  vulnerability. Decoys catch scouting, not exploits. See
  [Known limits](https://namandhakad712.github.io/Mirage/known-limits.html).
- No hack-back, ever. Passive deception only.
- No web pollution: decoys are never indexable, never served to verified
  search engines, never contain misinformation or live credentials.
- Not a hosted service. Self-hosted, no phone-home, telemetry off by default.

## The decision path

<img src="https://raw.githubusercontent.com/namandhakad712/Mirage/main/docs/assets/img/decision-path.svg" width="100%" alt="The Mirage decision path: a request is normalized, scored by eleven deterministic signals, mapped onto a five-rung verdict ladder, and only in protect mode acted on. Fail-open, local-only, opt-in enforcement, deterministic.">

Three implementations, one spec: the Go core, the TypeScript worker and
the Python package must produce identical verdicts on the shared golden vectors — 27 hand-computed
cases, 100 requests — and CI fails on any divergence. The eleven signals:

| Signal | Weight | Class | Fires when |
| --- | --- | --- | --- |
| `scanner_path` | 25 | high | the normalized path matches the scanner dictionary, or a dot-segment escape was attempted |
| `decoy_hit` | 30 | high | the path is a decoy catalog entry |
| `decoy_lead_follow` | 40 | high | a lead that exists only inside a decoy served earlier to this session |
| `honeytoken_use` | 50 | high | minted credential material is presented |
| `path_enumeration` | 25 | high | 8+ distinct unknown paths in the trailing 60 s |
| `ua_suspicious` | 15 | med | user agent matches the suspicious dictionary |
| `ua_rotation` | 20 | med | 4+ distinct user agents in 300 s, gated by a high-class signal |
| `no_cookie_persistence` | 15 | med | 5+ requests, never a cookie, nothing else fired |
| `headers_sparse` | 10 | med | fewer than 4 headers |
| `ua_missing` | 10 | med | no user agent at all |
| `tooling_curl` | 15 | med | `curl/…`, gated by a high-class signal |

History can tag, never escalate: cumulative score alone stops at `tag` —
only the request's own score and class pick the rung.

## Architecture

| Package | One line |
| --- | --- |
| `internal/model` | Shared decision types, session key `sha256(ip)[:32]`, the trusted-proxy client-IP walk (I6), reason-text sanitizer (I7). |
| `internal/config` | Strict YAML site config: fail-closed unknown-key rejection, every policy bound, the loopback dashboard-token requirement (I9, I11). |
| `internal/store` | SQLite (WAL) and in-memory stores behind one interface; versioned schema with safe migration. |
| `internal/events` | Bounded event queue: emission never blocks the hot path (I3); the worker's ring buffer drops the oldest instead. |
| `internal/detect` | The SIGNALS v1.1.1 decision engine: deterministic scoring, verdict ladder, gating rules; the golden-vector parity target. |
| `internal/decoy` | The decoy data layer: strict catalog loader, deterministic renderer, pollution suite (I8, I12–I14). |
| `internal/enforce` | The verdict gatekeeper: per-verdict budgets and the global kill switch (I5, I9). |
| `internal/connectors` | Denyfile, webhook, CrowdSec LAPI, Cloudflare and LLM analyst adapters behind one retry envelope. |
| `packages/mirage-worker` | The Cloudflare Worker: TypeScript port of the engine, zero runtime dependencies, fail-open (Apache-2.0). |

Decisions are made on an in-memory snapshot under a hard deadline — no
network call, disk wait or LLM call in the request path (I3) — and any
internal failure sends the request to the origin unmodified (I1).

Enforcement is opt-in (I9) and delivered by four connectors, each fail-open
by design and documented with its exact API surface in
[vendor notes](https://namandhakad712.github.io/Mirage/vendor-notes.html):
`denyfile` (nginx/Apache deny map, atomic rewrites), `webhook` (signed
HMAC-SHA256 notices), `crowdsec` (LAPI alerts + decisions) and `cloudflare`
(zone IP access rules, `mirage: `-prefixed). No connector credential lives
in the config file — only environment variable names (I11). The complete
annotated surface is [mirage.example.yaml](https://github.com/namandhakad712/Mirage/blob/main/mirage.example.yaml).

## The constitution

Every line of Mirage is checked against
[fifteen invariants](https://namandhakad712.github.io/Mirage/invariants.html).
The first three:

1. **Fail-open.** Any internal failure sends traffic to the origin unmodified.
2. **Never in the asset path.** Your pages never depend on Mirage to load.
3. **Hot path is local.** No network call, disk wait or LLM call while
   handling a request.

Plus: protected routes are never decoyed, bans are earned and reversible,
client IPs come only from trusted proxies, attacker data is treated as
hostile input, decoys are inert, enforcement is opt-in with a kill switch,
every action is explainable, and no internet pollution (I12–I15).

## Repository layout

```
Makefile             build and quality gates (make check runs every CI gate)
mirage.example.yaml  the complete annotated config surface
package.json         the npm engine package (@mirage-shield/engine)
docs/                the hosted documentation site (guide, reference,
                     specs, deploy guides) and the project constitution
spec/                normative specs: signals, adapter protocol, decoy catalog,
                     golden vectors shared by all implementations
data/                shared data files used by Go and TypeScript alike
internal/            Go core: model, config, store, events, detect, decoy,
                     edge (HTTP middleware), enforce, connectors
cmd/mirage/          the mirage CLI: init, doctor, posture, replay, serve,
                     upgrade, version
packages/            mirage-worker — TypeScript Cloudflare Worker (Apache-2.0);
                     mirage-python — the Python engine port; npm-installer —
                     @mirage-shield/mirage, the npm CLI installer package
lab/                 fault-injection and adversarial test lab
tools/               vector generator, docs-site sync + integrity gates,
                     install.sh — the shell one-command CLI installer
```

## Status

All components shipped and gated; the current release is
[v0.4.0](https://github.com/namandhakad712/Mirage/releases) — the LLM
analyst connector, one-command installers, self-upgrade, and provenance +
decision-models documentation. What exists now:

- The constitution: fifteen invariants, charter, claims policy, known
  limits, ADRs.
- The normative specs (SIGNALS v1.1.1, adapter protocol v1, decoy catalog
  v1), the shared data files, and the golden vectors — 27 cases / 100
  requests, hand-computed and machine cross-checked, plus a 720-request
  seeded fuzz corpus — run over four seeds in CI — that the Go,
  TypeScript and Python engines must answer identically.
- The Go core: model, config, store, events, enforce and connectors,
  race-tested; the SIGNALS engine and the decoy data layer; the edge
  middleware and the `mirage` CLI with `--json` machine output.
- The fault-injection lab proving the invariants hold under store, queue,
  connector, budget, deadline and kill-switch faults.
- The Cloudflare Worker — deployable today, response-identical to the Go
  edge on the shared vectors — and the same engine as an npm package.
- The technical whitepaper with the citation record
  ([CITATION.cff](https://github.com/namandhakad712/Mirage/blob/main/CITATION.cff) / BibTeX on the
  [paper page](https://namandhakad712.github.io/Mirage/paper.html)).
- The build layer: Makefile gates, CI (Go + worker + docs), the hosted
  documentation site with its sync and integrity tooling.

Version 1.0 is defined by exit criteria, not a date — see
[docs/design/MIRAGE-DESIGN.md]({{ site.baseurl }}/design/MIRAGE-DESIGN.html) section 12.
Watch [CHANGELOG.md](https://github.com/namandhakad712/Mirage/blob/main/CHANGELOG.md) for progress.

## Citing Mirage

The repository carries a [CITATION.cff](https://github.com/namandhakad712/Mirage/blob/main/CITATION.cff), so GitHub renders a
"Cite this repository" button — the citation target is the
[technical whitepaper](https://namandhakad712.github.io/Mirage/paper.html)
(threat model, decision path, invariants, evaluation, related work).

## License

- Core (Go): **AGPL-3.0** — see [LICENSE](https://github.com/namandhakad712/Mirage/blob/main/LICENSE).
- Adapters, SDKs and the Cloudflare Worker: **Apache-2.0** — see
  [packages/mirage-worker/LICENSE](https://github.com/namandhakad712/Mirage/blob/main/packages/mirage-worker/LICENSE).

## Security

Found something? Report it privately via GitHub's vulnerability reporting
on this repository — see [SECURITY.md](https://github.com/namandhakad712/Mirage/blob/main/SECURITY.md) for scope, the `mrg_`
honeytoken namespace and what is security-sensitive here. Supported: `main`
only.

## Contributing

Read [docs/charter.md]({{ site.baseurl }}/charter.html) first: contributions that add
hack-back, web poisoning or overclaiming will be declined. Decoy packs
(YAML, no code) and platform recipes are the lowest-barrier ways to help.
The dev setup, the spec-first rule and the quality gates are in
[CONTRIBUTING.md](https://github.com/namandhakad712/Mirage/blob/main/CONTRIBUTING.md).
