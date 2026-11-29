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

Installs `@mirage-shield/engine`: the SIGNALS v1.1.0 decision engine —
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
make check   # fmt, vet, race tests, golden vectors, slop scan
make build
```

The [quickstart]({{ site.baseurl }}/deploy/quickstart.html) walks the
whole path from clone to a running `look`-mode instance.

## What is deliberately not here

No Docker image is published, because one has never been built and
verified here; an untested `docker run` line would be a lie with a
shell prompt. No Homebrew formula for the same reason. When one is
actually built and run, it appears on this page with the command that
was verified — not before.

## Versions

| What | Version |
| --- | --- |
| Current release | v0.2.0 |
| Signal spec | SIGNALS v1.1.0 |
| Adapter protocol | v1 |
| Decoy catalog | v1 |
| Golden vectors | 20 cases, 68 requests |
| Licenses | AGPL-3.0 (Go core) · Apache-2.0 (Worker, engine package) |
