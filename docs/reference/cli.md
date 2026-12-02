---
layout: doc
title: "CLI Reference"
description: "The mirage CLI: serve, doctor, init, posture, replay, upgrade and version, with flags, exit codes and the --json output shapes."
category: reference
order: 3
---

The `mirage` binary has seven subcommands. `--config FILE` names the site
config on every subcommand that takes one — required on `serve`, `doctor`,
`posture` and `replay` (no default), and the file to write on `init`
(default `mirage.yaml`); `version` and `upgrade` take no config flag.
Exit codes are
uniform: **0** success, **1** failure or mismatch (the same convention
as the repo's quality gates, so scripts can trust a single check), and
**2** usage — an unknown flag or a leftover positional argument, printed
with the usage text to stderr.

## mirage serve

```bash
mirage serve --config mirage.yaml --upstream http://127.0.0.1:9000
```

Runs the core: loads and validates the config (strict — a bad config
exits 1 before serving anything), then runs two servers. The proxy binds
`listen`, scores every request that reaches it, forwards traffic to the
upstream, serves decoys per mode and drives enforcement and connectors.
The token-guarded dashboard binds its own loopback address
(`/healthz`, `/api/status`, `/api/events`, `/api/sessions`, `/api/bans`,
`POST /api/bans/revoke`). Any internal failure during a decision answers
`pass` to the request (I1).

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config FILE` | required | Site configuration file |
| `--upstream URL` | required | Upstream origin URL the proxy forwards to — there is no upstream key in the config |
| `--listen ADDR` | the config's `listen` (`127.0.0.1:8080`) | Proxy listen address |
| `--dashboard-addr ADDR` | `127.0.0.1:8090` | Dashboard listen address — loopback only, non-loopback binds are refused |

## mirage doctor

```bash
mirage doctor --config mirage.yaml
mirage doctor --config mirage.yaml --json
```

Validates a config file without serving: strict decoding, every policy
bound, the dashboard-token requirement, mode/enforcement consistency,
connector completeness. Human output lists each check; `--json` emits the
machine form. Shape:

```json
{
  "ok": true,
  "mode": "look",
  "spec_version": "1.1.1",
  "checks": [
    {"name": "config", "ok": true, "detail": "strict load"},
    {"name": "engine data files", "ok": true, "detail": "loaded"},
    {"name": "decoy catalog", "ok": true, "detail": "3 personas / 6 entries"},
    {"name": "store", "ok": true, "detail": "sqlite ok"},
    {"name": "connectors", "ok": true, "detail": "env resolved"},
    {"name": "kill switch", "ok": true, "detail": "off"}
  ]
}
```

The check names are real for a default config; the `detail` strings are
illustrative. The shape is exact: `ok`, `mode`, `spec_version`, and
`checks[]` of `{name, ok, detail}`.

`ok` is true only when every check passed; the process exits 0 on ok, 1
otherwise. (The JSON block above shows the shape of the envelope — field
values are illustrative.)

When `connectors.llm` is configured, `doctor` adds an `llm` check that
reports the provider, the model and whether the named environment
variable is present. A missing key is a **warning**, not a failure — the
analyst is post-decision and fail-open, so an unset variable degrades to
"no summaries", never to a failed check (see
[providers]({{ site.baseurl }}/guide/providers.html)).

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config FILE` | required | Site configuration file |
| `--json` | `false` | Emit machine-readable JSON instead of the check table |

## mirage init

```bash
mirage init                                  # asks where your site lives
mirage init --stack nginx                    # same walk, no question
mirage init --stack cloudflare --domain example.com
mirage init --undo                           # restore the last wizard change
```

The guided setup wizard. It asks one question — *where does your site
live?* — then walks that stack's checklist in plain language: what to
copy where, which dashboard page to open, and a **Test it** check with a
live result at every step that can have one. Every file the wizard
writes is backed up first with the diff shown, recorded in a ledger
(`mirage-wizard.json`), and reversible: `mirage init --undo` walks the
changes backwards one at a time.

The wizard always ends the same way: it writes a valid `mirage.yaml`
(`mode: "look"`, a fresh crypto/rand `dashboard_token`) and sets
`enforcement.armed_after` one week out — Mirage refuses enforcement
before that date, a week of quiet watching first. `mirage doctor`
shows the countdown. Exits 1 if the target exists (unless `--force`) or
a step cannot honestly complete; a skipped live check (for example, no
`--domain` for the Cloudflare path) is reported, not failed — the
wizard's exit code separates "broken" from "not checked".

The stacks: `cloudflare` (DNS check with an email-records warning,
token creation with the exact dashboard path and date, a generated
`wrangler.toml`, deploy commands, the live decoy check),
`wordpress` (honest: no plugin yet — walks the Cloudflare path),
`nginx` (a generated location snippet and the engine test),
`apache` (a generated `.htaccess` recipe with its limits stated),
`vercel` (honest: adapter not built yet), `unknown` (probes what a
scout would see at your door and recommends the next step).

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config FILE` | `mirage.yaml` | Configuration file to write |
| `--stack NAME` | asks | cloudflare, wordpress, nginx, apache, vercel or unknown |
| `--domain HOST` | asks | Your site's address, used by the live checks |
| `--force` | `false` | Run over an existing configuration |
| `--undo` | `false` | Undo the last wizard-made change (repeatable) |

## mirage posture

```bash
mirage posture --config mirage.yaml
mirage posture --config mirage.yaml --json
```

Reviews the site's effective posture from its config: mode, enforcement
state, budgets, protected routes and connector readiness. `--json` emits
`{"mode", "warnings", "checks": [{"name", "value"}]}` — there is no `ok`
key: any config that loads and validates exits 0, and `warnings` are
advisory. Use it before moving
up the [mode ladder]({{ site.baseurl }}/guide/modes.html) — it answers
"what would this config actually do" without booting the server.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config FILE` | required | Site configuration file |
| `--json` | `false` | Emit machine-readable JSON instead of the report |

## mirage replay

```bash
mirage replay --config mirage.yaml --vectors spec/golden-vectors/vectors.json
mirage replay --config mirage.yaml --vectors path/to/cases.json --json
```

Replays a vector file through the real engine and config, comparing every
expected field (signals, verdict, score, reason code) the way the test
suites do. Exit 0 only on full parity; exit 1 names the first mismatch and
counts the rest. `--json` emits `{"ok", "total", "passed", "failed",
"cases"}` — one entry per case with its first divergence. This is the
command for verifying a modified config or catalog
against the executable contract before deploying.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config FILE` | required | Site configuration file |
| `--vectors PATH` | `spec/golden-vectors/vectors.json` | Golden vector file to replay |
| `--json` | `false` | Emit machine-readable JSON instead of the per-case lines |

## mirage upgrade

```bash
mirage upgrade
mirage upgrade --dry-run
```

Self-update: fetches the latest GitHub release binary for the running
platform, SHA-256-verifies it against the release's
`checksums-sha256.txt`, and atomically replaces the running executable
(download to a temporary file, verify, rename into place — a failed step
never damages the installed binary). Exit **0** whether the binary was
already up to date or was upgraded; exit **1** on any failure — network
error, checksum mismatch, unwritable path. Release builds only: a dev
build (one whose `mirage version` reports `dev`) refuses, because a
development binary has no release channel to compare against.
`MIRAGE_UPGRADE_BASE` overrides the release download base — for testing
against a local mirror; a `GITHUB_TOKEN`, when set, is forwarded with
API requests (rate limits).

| Flag | Default | Meaning |
| --- | --- | --- |
| `--dry-run` | `false` | Report what would be fetched and verified, and exit, without replacing anything |

## mirage version

```bash
mirage version
```

Prints the build version; it accepts no flags. The decision protocol the
build speaks is version `1` and the signal spec is `1.1.1` — the same
versions carried in every Decision, so a deployed binary can be matched
to its spec revision.

## Notes for scripting

- `--json` exists on `doctor`, `posture` and `replay` only; `serve` logs,
  `init` writes a file, `version` and `upgrade` print their result.
- `--config` is required on `serve`, `doctor`, `posture` and `replay`;
  on `init` it selects the file to write (default `mirage.yaml`);
  `version` accepts none, and `upgrade` takes only `--dry-run`.
- An unknown flag or subcommand is a usage error (exit 2, printed with
  the usage text), matching the fail-closed-at-boot discipline of the
  config loader.
- Machine consumers should read the [agent
  page]({{ site.baseurl }}/agent/) for the full machine-readable
  surface.
