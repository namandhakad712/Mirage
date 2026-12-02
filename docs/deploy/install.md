---
layout: doc
title: "Install"
description: "Every verified way to get Mirage: two one-command installers, go install from the public tag, the npm engine package, the Worker, and from source."
category: deploy
order: 0
---

Every command on this page has actually been run, and what it produced
was checked. Nothing is listed here that was not installed and executed
from a clean state at least once.

## One command — everything

Two paths install the `mirage` CLI binary. Both download it from the
project's own GitHub Releases, verify it against `checksums-sha256.txt`
(SHA-256) before it is installed anywhere, and print exactly where they
put it. Nothing is added to `PATH` behind your back — if the install
directory is not on it, the exact `export` line to add is printed instead,
and no shell config is ever edited.

```sh
# engine library + CLI binary + docs pointers
npm install -g github:namandhakad712/Mirage

# or, no npm at all:
curl -fsSL https://raw.githubusercontent.com/namandhakad712/Mirage/main/tools/install.sh | bash
```

The shell path is `tools/install.sh`
([source](https://github.com/namandhakad712/Mirage/blob/main/tools/install.sh)):
it needs `curl` or `wget` and `sha256sum` or `shasum`, covers linux and
macOS on amd64/arm64, installs to `~/.local/bin` by default, runs
`mirage version` once to prove the binary executes, and refuses a checksum
mismatch without installing anything. Its knobs:

| Variable | Default | Effect |
| --- | --- | --- |
| `MIRAGE_VERSION` | latest | Pin a release, e.g. `0.3.1` |
| `MIRAGE_INSTALL_DIR` | `$HOME/.local/bin` | Where the binary goes |
| `MIRAGE_RELEASES_API` | `https://api.github.com/repos/namandhakad712/Mirage` | Releases API base (mirrors, testing) |
| `GITHUB_TOKEN` | unset | Optional bearer token for the releases API (rate-limited environments); forwarded, never echoed |

The npm path installs the `@mirage-shield/engine` library and links the
`mirage` command; the shim fetches the SHA-256-verified release binary
into `~/.mirage/bin` on first run — it prints that it is downloading, and
`MIRAGE_SKIP_DOWNLOAD=1` refuses. One honest caveat: a global
`npm i -g github:…` currently fails inside npm itself (ENOTDIR/EUSAGE on
scoped git dependencies, npm 10.8/11.x), so the verified git-URL form is
the project-local one. The dedicated npm CLI installer package,
`@mirage-shield/mirage` (zero dependencies, Node 18+), is publish-ready;
registry tarballs install globally without that npm bug, and until it is
published the same installer runs from a checkout directory.

What was verified for this page: the installer logic — download, SHA-256
verification, checksum-mismatch refusal, offline behavior, version
pinning — runs offline against a local mock of the release endpoints in
`packages/npm-installer`'s test suite (`npm test` inside that package);
`tools/install.sh` was run the same way against a local mirror of a
release (success, pinned install, tampered-checksum refusal); the npm path was
exercised end to end against the live repository: the project-local
git-URL install builds the worker (npm passes `npm_config_global=true`
down to `prepare`, so prepare forces it back to false and includes dev
dependencies; the build invokes the local TypeScript compiler directly
rather than `npx tsc`), and `npx mirage version` self-served the
verified release binary and ran it. The global `-g` git-URL form is
documented as NOT working: it fails inside npm itself, and the CI job
gates the working project-local form instead.

## Go core — the CLI

```sh
go install github.com/namandhakad712/Mirage/cmd/mirage@latest
```

Requires Go 1.23 or newer. Installs the `mirage` binary into
`$(go env GOPATH)/bin` — `serve` (transparent proxy + dashboard),
`doctor`, `init`, `posture`, `replay`, `version`. The module path is
the repository itself, so the proxy resolves it straight from the tag.

## Node / TypeScript — the engine as a library

```sh
npm install github:namandhakad712/Mirage
```

Installs `@mirage-shield/engine`: the SIGNALS v1.1.1 decision engine —
eleven deterministic signals, the verdict ladder, decoy routing — with
zero runtime dependencies and TypeScript declarations included. The
built `dist/` ships in the repository, so the package installs with
lifecycle scripts blocked (npm 11's default) and needs no build step:

```js
import { Engine, defaultRules } from "@mirage-shield/engine";

const engine = new Engine(defaultRules());
const decision = engine.decide({
  method: "GET",
  path: "/.env",
  clientIp: "203.0.113.7",
  userAgent: "Mozilla/5.0",
  headerCount: 8,
  hasCookie: false,
  tsMs: Date.now(),
  allowlisted: false,
});
// decision.verdict === "decoy_route", decision.score === 25
```

The same engine runs at the edge (the Cloudflare Worker) and in the
browser ([the playground]({{ site.baseurl }}/playground.html)) — all
three are held to the [golden vectors]({{ site.baseurl }}/spec/golden-vectors/HAND-COMPUTED.html).

## Cloudflare Worker — the edge

```sh
git clone https://github.com/namandhakad712/Mirage
cd Mirage/packages/mirage-worker
npm install
npm run build
npx wrangler deploy
```

The [Worker guide]({{ site.baseurl }}/deploy/cloudflare-worker.html)
covers the wrangler configuration, the boundary of what the edge port
does, and how CI holds it to vector parity with the Go core.

## From source — everything

```sh
git clone https://github.com/namandhakad712/Mirage
cd Mirage
make build   # ~1 s: emits ./bin/mirage
make check   # optional, ~2 min: every gate CI runs (fmt, vet, race tests, vectors, slop)
```

The [quickstart]({{ site.baseurl }}/deploy/quickstart.html) walks the
whole path from clone to a running `look`-mode instance. The `go install`
binary above carries the data lists, decoy catalog and golden vectors
embedded — disk files always win when a checkout is present — so the CLI
works from any directory (verified from a bare one: `doctor` 6/6,
`replay` 22/22).

## Python — the engine as a library

```sh
pip install git+https://github.com/namandhakad712/Mirage#subdirectory=packages/mirage-python
```

Installs `mirage-shield-engine` — the same SIGNALS v1.1.1 decision
engine, zero runtime dependencies, Python 3.9+:

```python
from mirage_shield_engine import Engine, Request, default_rules

engine = Engine(default_rules())
decision = engine.decide(
    Request(method="GET", path="/.env", client_ip="203.0.113.7",
            user_agent="Mozilla/5.0", header_count=8, has_cookie=False,
            ts_ms=1_780_000_000_000, allowlisted=False)
)
# decision.verdict == "decoy_route", decision.score == 25
```

## Linux servers — systemd

The repository ships a hardened unit,
[mirage.service](https://github.com/namandhakad712/Mirage/blob/main/mirage.service)
(verified with `systemd-analyze verify`): dedicated unprivileged user,
loopback-only listeners, `ProtectSystem=strict`, writes nothing beyond
the store directory, config under `/etc/mirage/`.

```sh
sudo useradd --system --home /var/lib/mirage mirage
sudo mkdir -p /etc/mirage && sudo cp mirage.yaml /etc/mirage/   # from `mirage init`
sudo cp mirage.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mirage
```

The unit's `ExecStart` assumes the binary at `/usr/local/bin/mirage`
(copy a release binary there, or symlink your `go install` target) and
an origin at `http://127.0.0.1:9000` — adjust both to your topology.
Mode and kill-switch changes need a `systemctl restart mirage`: the
config is read once at boot, never watched. The full server topology
(nginx in front, deny maps) is the [nginx
guide]({{ site.baseurl }}/deploy/nginx.html).

## Upgrading the CLI — `mirage upgrade`

```sh
mirage upgrade             # self-update to the latest release
mirage upgrade --dry-run   # show what would happen, change nothing
```

New in v0.4.0. `mirage upgrade` fetches the latest release from the same
GitHub Releases, verifies its SHA-256 against `checksums-sha256.txt`, and
atomically replaces the running binary — the old binary stays in place
until the new one has verified, and a failed verification installs
nothing. It is opt-in: nothing updates silently. It requires a release
build — a development build without a release stamp refuses rather than
guess — and `MIRAGE_UPGRADE_BASE` overrides the releases base URL, for
testing against a local mirror.

## What is deliberately not here

No Docker image is published, because one has never been built and
verified here; an untested `docker run` line would be a lie with a
shell prompt. No Homebrew formula for the same reason. When one is
actually built and run, it appears on this page with the command that
was verified — not before.

## Versions

| What | Version |
| --- | --- |
| Current release | v0.5.0 |
| Signal spec | SIGNALS v1.1.1 |
| Adapter protocol | v1 |
| Decoy catalog | v1 |
| Golden vectors | 27 cases, 100 requests |
| Licenses | AGPL-3.0 (Go core) · Apache-2.0 (Worker, engine package) |
