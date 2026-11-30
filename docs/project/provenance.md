---
layout: doc
title: "Provenance — what is original, what is vendored"
description: "The straight answer to 'is Mirage a bundle of other open-source packages?': the full dependency inventory, the one vendored asset, and the counted lines of original code."
category: project
order: 8
---

"Is this project just a bundle of other open-source packages?" — a fair
question, asked directly, so here is the direct answer: **no.** Mirage is
one decision engine, specified and implemented in this repository, with a
deliberately tiny dependency surface. Below is the complete inventory —
countable from any checkout, as of v0.4.0 — and the counted lines of
original code. Nothing on this page is an estimate; every number came
from running the commands in the audit box at the bottom.

## The dependency inventory — all of it

### The Go core: two direct dependencies

From `go.mod`: **2 direct** —

- `gopkg.in/yaml.v3` — config and catalog loading.
- `modernc.org/sqlite` — the pure-Go SQLite port (no CGO; release
  binaries build with `CGO_ENABLED=0`).

Plus **10 indirect**, every one pulled in through those two — mostly the
pure-Go SQLite port's own machinery. `go list -m all` resolves **28
modules, Mirage itself included**; the modules beyond the two direct ones
are transitive requirements of the SQLite port and the YAML library, not
choices Mirage made.

### The npm packages: zero runtime dependencies

Both manifests were read directly. The engine library manifest
(`package.json`, published as `@mirage-shield/engine`) has **no
`dependencies` field at all**. The Worker manifest
(`packages/mirage-worker/package.json`, `@mirage-shield/mirage-worker`)
lists **`devDependencies` only** — TypeScript, vitest, the Workers type
definitions, js-yaml and @types/node — which are build-and-test tooling
that never ship in the published package. Runtime imports: none.

### The Python package: zero runtime dependencies

`packages/mirage-python/pyproject.toml` declares `dependencies = []` —
the engine is standard library only (`hashlib`) and the rule snapshot is
embedded as Python literals. (Its `setuptools` build requirement applies
at build time, not at runtime.)

### The browser playground: zero dependencies

`docs/assets/js/simulator.js` is a plain ES module with no imports; the
parity harness that pins it to the golden vectors
(`tools/check_simulator.mjs`) runs on plain Node with no dependencies.

## The one vendored asset

**GSAP 3.13.0** — one file, `docs/assets/js/vendor/gsap.min.js`, the
unmodified dist build with its license banner intact. It powers the docs
site's entrance and scroll animations only: it is never loaded from a
CDN, never used by the engine, the CLI, the Worker, the Python package
or any docs content, and the site renders completely without it — the
motion rules in the [design system]({{ site.baseurl }}/design-system.html)
make animation additive, never gating. It is the only vendored
third-party file under `docs/assets/`; the `ls` in the audit box proves
that as quickly as it proves anything.

## What is original — counted lines, rounded

Lines counted with `find` + `wc -l` on this tree, rounded, as of v0.4.0:

| Area | Lines (rounded) | What it is |
| --- | --- | --- |
| Go engine — `internal/` + `cmd/` | ≈ 9,000 (≈ 18,000 with tests) | the engine, service, decoys, enforcement, connectors, store, CLI |
| TypeScript Worker port — `packages/mirage-worker/src` | ≈ 1,400 (+ ≈ 650 tests) | the same engine for the edge, zero runtime deps |
| Python port — `packages/mirage-python` | ≈ 900 (+ tests) | the same engine as a pip package |
| Spec suite + golden vectors — `spec/` | ≈ 2,600 | SIGNALS, adapter protocol, decoy catalog spec, 27 hand-computed cases / 100 requests |
| Decoy catalog — `spec/decoy-catalog/catalog.yaml` | 169 | 3 personas, 6 entries — data, not code |
| Shared data lists — `data/` | 151 | scanner paths, UA dictionaries, reason texts, reserved hosts, token formats |
| Docs site + design system — authored markdown + JS/CSS | ≈ 3,600 + ≈ 4,500 | the guide, reference, deploy pages, playground, design system (vendored GSAP and generated mirrors/manifests excluded) |
| Whitepaper | 9-page PDF | `docs/assets/paper/mirage-whitepaper.pdf`, ~200 KB, vector text |
| CI, gates and tooling — `tools/`, `Makefile`, `.github/workflows/` | ≈ 3,000 (+ ≈ 1,700-line fault-injection lab in `lab/`) | generators, site gates, fuzz harnesses, release pipelines |

The Worker's committed `dist/` (≈ 1,300 lines) is generated from `src/`
by a committed build script and CI-verified byte-identical — it exists so
`npm install github:...` ships built code without a network build, and
is not counted above as original prose.

## Why so few dependencies

Supply-chain minimization is an explicit design stance, not an accident
of scope — the [charter]({{ site.baseurl }}/charter.html) and the
[invariants]({{ site.baseurl }}/invariants.html) treat every dependency
as attack surface to justify, and Mirage's honest claim is small enough
not to need wrapping:

- **No runtime framework anywhere.** The Go core is standard library
  (`net/http`, pure-Go SQLite); the Worker is a raw fetch handler; the
  Python engine is pure stdlib; the docs site is Jekyll plus one vendored
  JavaScript file.
- **Every enforcement connector is opt-in** (I9). An out-of-the-box
  Mirage makes zero outbound calls; there is nothing bundled in behind
  your back.
- **The two Go dependencies earn their place**: without pure-Go SQLite
  there is no single-file durable store, and without a YAML library
  there is no annotated config format. Everything else was written here.

## Audit it yourself

Run these from a checkout; none of them need network or a build:

```sh
go list -m all                        # every module in the build: 28, Mirage included
go mod graph                          # the full dependency graph, one edge per line
cd packages/mirage-worker && npm ls   # the dependency tree: dev-only
ls docs/assets/js/vendor/             # gsap.min.js — the only vendored asset
grep -rn "[c]dn" docs/                # no matches: nothing loads from a CDN
```

The bracket in `[c]dn` keeps the command from matching the page you are
reading; run it without the bracket and the only hit it finds is this
page itself.

## Why it can look like "a bundle of packages"

Here is the honest explanation of the impression. Mirage is **one engine
packaged for four runtimes** — a `go install` CLI, an npm engine library,
a pip package, and a Cloudflare Worker — and from the outside, four
installable packages from one repository reads exactly like "a bundle of
other open-source packages." It is not: each package ships the same
decision engine written in this repository, three times over (Go,
TypeScript, Python) against one specification, held to identical
decisions by golden vectors this repository generated. The npm and pip
packages carry zero runtime dependencies; the Go module carries two; the
only vendored file animates a documentation page. What is bundled is the
work — not other people's work.

For what the engine actually decides, see [decision
models]({{ site.baseurl }}/reference/decision-models.html); for what
leaves your host when you opt into connectors, see [vendor
notes]({{ site.baseurl }}/vendor-notes.html).
