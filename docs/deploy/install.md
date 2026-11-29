---
layout: doc
title: "Install"
description: "Every verified way to get Mirage: go install from the public tag, the npm engine package straight from the repository, the Cloudflare Worker, and from source."
category: deploy
order: 0
---

Every command on this page has actually been run, and what it produced
was checked. Nothing is listed here that was not installed and executed
from a clean state at least once.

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

## What is deliberately not here

No Docker image is published, because one has never been built and
verified here; an untested `docker run` line would be a lie with a
shell prompt. No Homebrew formula for the same reason. When one is
actually built and run, it appears on this page with the command that
was verified — not before.

## Versions

| What | Version |
| --- | --- |
| Current release | v0.3.1 |
| Signal spec | SIGNALS v1.1.1 |
| Adapter protocol | v1 |
| Decoy catalog | v1 |
| Golden vectors | 27 cases, 100 requests |
| Licenses | AGPL-3.0 (Go core) · Apache-2.0 (Worker, engine package) |
