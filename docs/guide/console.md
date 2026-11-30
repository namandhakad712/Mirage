---
layout: doc
title: "Operator Console"
description: "The token-guarded console embedded in the mirage binary: live decision feed, verdict ladder, sessions, and one-click ban reversal."
category: guide
order: 11
---

The operator console is the human surface of the dashboard listener: a
single-page app embedded in the `mirage` binary itself (via `go:embed` —
no CDN, no external fetches, no build step) that renders what the
decision path is doing right now. It binds with `mirage serve`'s
dashboard listener, on `127.0.0.1:8090` by default, and lives at
`/console`.

![The operator console: status line, overview card with the verdict ladder, and the live decision feed]({{ site.baseurl }}/assets/img/console.png)

## Opening it

The console asks for the `dashboard_token` from your `mirage.yaml`. The
token lives only in your browser's localStorage and rides the
`X-Mirage-Dashboard-Token` header on every API call — never a URL
parameter, which would leak into proxy logs and browser history. The
console shell itself carries no data: every number on screen arrives
through the token-guarded API, so the shell serves without a token and
an unauthenticated scan of the listener learns nothing.

What you see once connected:

- **Status line** — the operating mode as a badge (look, tripwires,
  protect), uptime, live engine sessions, queue depth and drops, and a
  health dot per connector.
- **Overview** — a bounded recent window (the newest 500 stored events)
  folded into one picture: request count, decoy routes served,
  honeytoken uses (highlighted when non-zero — a leaked credential in
  use deserves the loudest card on the page), the verdict ladder as
  bars, the hottest signals, and the top clients by request volume with
  their peak score and newest verdict.
- **Live feed** — the newest 50 stored events: verdict chips, actions,
  request scores, reason codes (`SIG-101` …), client IPs, paths, and the
  signals that fired. The page polls every 2.5 s; the pause button
  stops it.
- **Sessions and bans** — the rolling per-session summaries and the
  active ban records.

![The sessions table and the active-bans panel with the revoke button]({{ site.baseurl }}/assets/img/console-detail.png)

## One-click reversal

Every active ban row carries a **revoke** button: two deliberate clicks
(the second click confirms within three seconds), then the record is
deactivated and the connectors' deny state heals on the next reconcile
pass — within one 30 s cycle, the same self-healing path the reconciler
always uses. Reversal is idempotent: clicking again on an already
revoked ban is a success with nothing to do, because reversal must
always be safe to click again.

One honest note: revoking a ban does not un-honeytoken the attacker. A
session that presents a leaked honeytoken a second time re-bans
immediately — renewal is by design — while a clean request from the
same address passes through the moment the ban is revoked.

## The API underneath

The console is a thin client over the dashboard API, and the API is a
first-class surface you can script:

| Route | Method | Answer |
|---|---|---|
| `/healthz` | GET | fixed `{"status":"ok"}` — the load-balancer probe, tokenless by design |
| `/api/status` | GET | mode, versions, uptime, sessions, queue, store, connector health |
| `/api/overview` | GET | the recent-window fold the console's overview card renders |
| `/api/events?limit=50` | GET | stored decision events, newest first |
| `/api/sessions?limit=50` | GET | rolling per-session summaries |
| `/api/bans?limit=50` | GET | active ban records |
| `/api/bans/revoke` | POST | `{"ip": "...", "reason": "SIG-104"}` — one-click reversal |

Every route except `/healthz` requires the token. A matched path with
the wrong method answers `405` naming the right one; an unmatched path
answers a fixed `404`; every response is JSON with
`Cache-Control: no-store` — decision evidence must never come from a
cache. Limits default to 50 and clamp at 1000: an unbounded caller must
not be able to page the whole event log in one request.

```sh
TOKEN=$(grep -oP '(?<=dashboard_token: ")[0-9a-f]{64}' mirage.yaml)
curl -s -H "X-Mirage-Dashboard-Token: $TOKEN" \
  http://127.0.0.1:8090/api/overview | python3 -m json.tool
```

## Security posture

The console is read-only except ban reversal. The listener binds
loopback by default; putting it on another address is a deliberate
configuration choice you make, not a default you discover. Token
comparison is constant-time (both sides hashed first, so even the
token's length is not observable), failure bodies are fixed words with
no echoed input, and the console renders every dynamic value through
`textContent` — nothing a scanner planted in a path or user agent can
inject markup into the page. The console shell answers with
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and
`Cache-Control: no-store`.

## Honest limits

The overview is a pulse check, not analytics: it folds the newest 500
stored events — bounded on purpose. Events reach the store through the
asynchronous drainer, so the newest few seconds can lag the live proxy
by one flush cycle. Ban records appear only for *applied* bans:
`protect` mode with `enforcement.enabled: true` writes them; in `look`
or `tripwires` mode the verdicts still compute (and still show in the
feed) but nothing is enforced and the bans panel stays empty — that is
the mode ladder working as specified, not a gap.
