---
layout: doc
title: "Decision Models"
description: "SIGNALS v1.1.1: one deterministic decision model — eleven fixed signals, the verdict ladder, session semantics, and the parity gates across four implementations."
category: reference
order: 4
---

"Is Mirage ready for decision models?" — yes, in the exact sense that
exactly one exists, and it is fully specified, implemented, and gated:
**SIGNALS v1.1.1**, a deterministic scoring model with eleven fixed
signals. Three production implementations run it (the Go core, the
TypeScript Worker port, the Python package), plus an in-browser
[playground]({{ site.baseurl }}/playground.html) built for teaching it —
all four held to identical decisions on the shared golden vectors, the
three engines also on a seeded fuzz corpus, CI-enforced on every push.
There is no second model, no learned model, and no model tuning: one
spec, one set of numbers.

## The eleven signals

Weights, classes and reason codes are fixed in
[spec/SIGNALS.md]({{ site.baseurl }}/spec/SIGNALS.html) (v1.1.1,
normative). `high` classes can escalate; `medium` classes alone can
never ban (I5). Evaluation order is the table order 1→11; a signal later
in the order may read, but never change, the outcome of an earlier one.

| # | Signal | Weight | Class | Reason | Fires when |
| --- | --- | --- | --- | --- | --- |
| 1 | `scanner_path` | 25 | high | SIG-101 | Normalized path matches `data/scanner-paths.txt`, or a dot-segment escape fired |
| 2 | `decoy_hit` | 30 | high | SIG-102 | Normalized path matches a decoy catalog entry; **suppressed** when `scanner_path` fired the same request (a scanner-list hit already explains it) |
| 3 | `decoy_lead_follow` | 40 | high | SIG-103 | Path matches a lead that exists only inside a decoy served earlier to this session |
| 4 | `honeytoken_use` | 50 | high | SIG-104 | Credential material visible in the request matches a honeytoken minted for a decoy served to this session |
| 5 | `path_enumeration` | 25 | high | SIG-105 | ≥ 8 distinct unknown paths in the trailing 60 s window |
| 6 | `ua_suspicious` | 15 | medium | SIG-106 | User-Agent matches `data/ua-suspicious.txt` (case-insensitive substring) |
| 7 | `ua_rotation` | 20 | medium | SIG-107 | ≥ 4 distinct non-empty user agents in the trailing 300 s **and** a signal from 1–5 fired this same request (gated) |
| 8 | `no_cookie_persistence` | 15 | medium | SIG-108 | Request count ≥ 5, no Cookie header ever in the session, cumulative score was 0 before, and no signal fired earlier in this request (gated) |
| 9 | `headers_sparse` | 10 | medium | SIG-109 | `header_count < 4` |
| 10 | `ua_missing` | 10 | medium | SIG-110 | User-Agent absent or empty |
| 11 | `tooling_curl` | 15 | medium | SIG-111 | User-Agent matches `curl/` **and** a signal from 1–5 fired this same request, earlier in evaluation order (gated) |

The gating rules exist to kill the classic false positives: a `curl/`
health probe, a privacy tool rotating user agents, and a cookie-less
client are each innocent alone, and the gates hold them under the tag
threshold unless corroborating evidence fires in the same request.

## The verdict ladder

Rungs, lowest to highest: `observe` < `tag` < `decoy_route` <
`throttle` < `ban`. Let `request_score` be the sum of the weights that
fired this request, `request_class` the highest class among them,
`cum_before` the session cumulative score before this request, and
`path_protected` whether the normalized path is a protected route (I4).

| Rung | Condition |
| --- | --- |
| `tag` | `request_score ≥ 15` OR `cum_before ≥ 25` |
| `decoy_route` | `request_score ≥ 25` AND `request_class = high` AND the path is decoyable (a decoy entry, not protected) |
| `throttle` | `request_score ≥ 40` |
| `ban` | `honeytoken_use` fired, OR (`decoy_lead_follow` fired AND the path is not protected), OR (`request_score ≥ 60` AND `request_class = high`) |

The verdict is the highest rung whose condition holds. Two rules sit on
top of the ladder:

- **The protected-route cap (I4):** on a protected path the verdict is
  capped at `tag`, with one exception — `honeytoken_use` survives the cap
  and produces `ban` (a leaked fake credential in use is near-certain
  evidence regardless of route).
- **History can tag, never escalate:** the rung uses only the request's
  own score and class. A clean-looking request in a dirty session can
  tag (via `cum_before ≥ 25`) but can never throttle or ban on history
  alone.

Ban parameters: a single address, TTL 30 minutes, reason code = the
highest-weight signal of the request — always reversible (I5, I15).
Renewal: a request from an address holding an unexpired ban renews it —
verdict `ban`, the ORIGINAL reason code, the remaining TTL, no signals,
no rescore. A banned address must not earn its way out with
clean-looking requests; flipping the kill switch disarms renewal on the
next decision (I9).

## The session model

- **Session key** = the first 32 hex characters of `sha256(client_ip)`.
- **Expiry:** after 30 idle minutes, state resets before scoring — a new
  session epoch, cumulative score 0.
- **Windows:** `ua_seen` keeps only the trailing 300 s, `unknown_paths`
  only the trailing 60 s, pruned after every request.
- **Recorded score:** the event records the cumulative score *after* the
  request; the verdict rung reads only the request's own score and class.

## Why deterministic by design

A deterministic model is an auditable one: every verdict can be replayed
from the spec and the event record, by anyone, in any of the four
implementations, with the same arithmetic — that is what the golden
vectors are. The claims policy bans "AI-powered defense" phrasing for a
reason: Mirage is rule-based on purpose. Determinism is also what makes
I3 possible — no network call, disk wait or LLM call while handling a
request — so no verdict ever waits on anything. The [LLM
analyst]({{ site.baseurl }}/guide/providers.html) sits strictly
post-decision: it reads an enforcement event and explains it; it never
scores, never gates, never blocks.

## The parity story

Four implementations run this one model:

| Implementation | Runs where | Vector gate |
| --- | --- | --- |
| Go core (`internal/detect`) | the `mirage` CLI, transparent proxy | `internal/detect` and `internal/service` suites replay all cases |
| TypeScript port (`packages/mirage-worker`) | Cloudflare Worker, npm engine library | `engine.vectors.test.ts` replays all cases |
| Python port (`packages/mirage-python`) | `pip install` engine package | `tests/test_vectors.py` replays all cases |
| Browser playground (`docs/assets/js/simulator.js`) | the [playground page]({{ site.baseurl }}/playground.html) | `tools/check_simulator.mjs` replays all cases through the same module the page loads |

What holds them together, all counted from the repository:

- **Golden vectors:** 27 hand-computed cases, 100 requests
  (`spec/golden-vectors/vectors.json`, cross-checked by an independent
  reference engine in `tools/gen_vectors.py`; the arithmetic for every
  case is written out in the [hand-computed
  record]({{ site.baseurl }}/spec/golden-vectors/HAND-COMPUTED.html)).
  CI's `go` job (race tests plus the generator cross-check), `worker` job
  (`npm test`) and `simulator` job (the playground parity harness) replay
  them; the Python package ships the same replay suite in its own tests.
- **Fuzz agreement:** 720 seeded random requests per run (120 sessions ×
  6 requests), run over four seeds in CI's `fuzz` job (`make fuzz`),
  answered identically by the Go, TypeScript and Python engines —
  verdict, cumulative score, fired-signal list in evaluation order, and
  reason code must all match.
- **Playground parity:** CI's `simulator` job replays every vector case
  through the same engine module the browser page loads, so the page
  cannot drift from the spec it teaches.

Any divergence among implementations is a spec bug by definition: three
runtimes wrote the same behavior only if the behavior is actually
specified.

## What is deliberately not in the model

- **No machine learning.** No training, no learned weights, no model
  updates from your traffic. Weights and thresholds are numbers in a
  versioned spec.
- **No per-site tuning.** One spec, one set of thresholds, four
  implementations — a Mirage verdict means the same thing on every
  install, which is what makes shared analysis and the vectors possible.
- **No timing or TLS-fingerprint signals yet.** v1.1.1 scores
  request-shape signals only; JA3/JA4 mismatch and machine-regular timing
  are planned additions, not present claims
  ([known limits]({{ site.baseurl }}/known-limits.html)).
- **Rule-based means rule-gapped.** Deterministic also means no
  imagination: novel reconnaissance patterns need new rules, and a
  patient attacker who stays under every threshold is tagged, not
  caught. The honest boundary list is
  [known limits]({{ site.baseurl }}/known-limits.html).

## The readiness checklist

Every number below was counted from the repository, not estimated:

- Signal spec **SIGNALS v1.1.1**, adapter protocol v1 — carried in every
  decision and every `mirage version`.
- **11** signals, fixed weights and classes, three gated.
- **27** hand-computed golden vector cases, **100** requests.
- **720** seeded fuzz requests per run, over **4** seeds in CI
  (2,880 request comparisons across the three engines).
- **4** CI jobs gate the model: `go` (race tests + vector
  cross-check), `worker` (vectors in TypeScript), `simulator`
  (playground parity), `fuzz` (three-engine agreement).
- **4** implementations held to identical decisions: Go, TypeScript,
  Python, browser.

If you came here to ask "should I put an ML model in front of Mirage":
the answer the architecture gives is no — put it *beside* Mirage, read
the events, and leave the verdicts deterministic and replayable.
