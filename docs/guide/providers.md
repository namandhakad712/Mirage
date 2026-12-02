---
layout: doc
title: "Providers — the LLM analyst"
description: "connectors.llm: after a ban, an OpenAI-compatible chat-completions call writes a short operator summary. Post-decision, fail-open, key in the env."
category: guide
order: 8
---

Mirage's verdicts are computed by a deterministic engine that never calls
out to anything (I3). The LLM analyst — `connectors.llm`, the fifth
connector, new in v0.4.0 — exists for the operator on duty, not for the
decision path: after a ban is applied or revoked, Mirage POSTs a compact
enforcement event (JSON) to an OpenAI-compatible `/chat/completions`
endpoint and logs the model's short summary next to the enforcement
record. You come back from a page and read what happened in plain language.

> **The contract, testable.** The LLM analyst is advisory: summaries for
> the operator, never enforcement. It runs only after an enforcement
> event (a ban applied or revoked) — never per request, never in the
> decide path (I3). This is not just a promise in prose:
> `internal/service/llm_request_path_test.go` asserts in CI that twenty
> clean requests trigger zero LLM calls and that exactly one call
> follows one ban. If a request could ever reach the analyst, that test
> fails the build.

## What it is — and what it is not

**It is post-decision and explain-only.** The deterministic SIGNALS engine
decides every verdict alone, from an in-memory snapshot, under a hard
deadline. The analyst receives a copy of the enforcement event *after*
the gatekeeper has applied or revoked a ban, and writes a few sentences
about it.

**It is not in the request path (I3).** No request waits on an LLM. No
network call, disk wait or LLM call happens while handling a request —
that invariant governs the analyst like everything else.

**It never influences a verdict and never blocks.** A wrong or bizarre
summary is a wrong line of text in a log — it cannot ban, unban, throttle
or change a score.

**It fails open like every connector.** Any provider failure — timeout,
missing key, 4xx, 5xx, malformed response — is logged and dropped. A dead
analyst costs you a summary line; traffic and enforcement are untouched.

## The configuration block

All five keys, exactly as the loader enforces them:

| Key | Type | Default | Bound / validation |
| --- | --- | --- | --- |
| `connectors.llm.provider` | string | `""` (disabled) | Required when the block is set; one of `openai`, `anthropic`, `gemini`, `groq`, `mistral`, `openrouter`, `ollama`, `custom` |
| `connectors.llm.base_url` | string | `""` | Override of the provider default; required for `custom`; must be an http(s) URL |
| `connectors.llm.api_key_env` | string | `""` | NAME of the environment variable holding the key — never a key value (I11); required for the six hosted providers, optional for `ollama` and `custom` |
| `connectors.llm.model` | string | `""` | Required, non-empty — an explicit choice; there is no silent default model |
| `connectors.llm.timeout_ms` | int | `8000` | 1000..30000 |

The `model` key being required is deliberate: which model summarizes your
enforcement events is a decision you should make out loud, not a default
that ships silently. The key handling follows I11 — the config file carries
only the *name* of the environment variable; the value is resolved at call
time and never stored or logged.

## One connector, every provider

All of the supported providers expose the same wire format — the
OpenAI-compatible chat-completions surface — which is why one connector
covers them all. Setting `provider` picks the default base URL; setting
`base_url` overrides it.

| Provider | Default base URL |
| --- | --- |
| `openai` | `https://api.openai.com/v1` |
| `anthropic` | `https://api.anthropic.com/v1` |
| `gemini` | `https://generativelanguage.googleapis.com/v1beta/openai` |
| `groq` | `https://api.groq.com/openai/v1` |
| `mistral` | `https://api.mistral.ai/v1` |
| `openrouter` | `https://openrouter.ai/api/v1` |
| `ollama` | `http://127.0.0.1:11434/v1` (loopback — local) |
| `custom` | your `base_url` |

The exact HTTP surface — headers, body shape, retry envelope, response
handling — is documented in [vendor
notes]({{ site.baseurl }}/vendor-notes.html), beside the other connectors.

## A complete example

In the voice of `mirage.example.yaml`:

```yaml
connectors:
  llm:
    # The analyst provider — picks the default base URL and the key
    # rules. One of: openai, anthropic, gemini, groq, mistral,
    # openrouter, ollama, custom. Required when the block is set.
    provider: "groq"

    # Override of the provider's default base URL. Default: "" (use the
    # provider default). Required when provider is "custom"; must be
    # an http(s) URL.
    base_url: ""

    # NAME of the environment variable holding the API key (I11 — never
    # the key itself in this file). Required for the six hosted
    # providers; optional for "ollama" (no key) and "custom".
    api_key_env: "MIRAGE_LLM_API_KEY"

    # The model that writes the summaries. Required, non-empty — an
    # explicit choice. One suggestion: any OpenAI-compatible model works.
    model: "llama-3.1-8b-instant"

    # Per-call timeout in milliseconds. Default: 8000. Bound: 1000..30000.
    timeout_ms: 8000
```

And the key, exported in the shell that runs `mirage serve` — never in
`mirage.yaml`:

```bash
export MIRAGE_LLM_API_KEY=...
```

## The providers

Where to create a key, and one starter model each. The model suggestions
are exactly that — **one suggestion; any OpenAI-compatible model works**
— pick whatever your account has access to.

### OpenAI

Create a key at <https://platform.openai.com/api-keys>; pricing at
<https://platform.openai.com/docs/pricing>. One suggestion:
`gpt-4o-mini`.

```yaml
connectors:
  llm:
    provider: "openai"
    api_key_env: "MIRAGE_LLM_API_KEY"
    model: "gpt-4o-mini"
```

### Anthropic

Create a key at <https://console.anthropic.com/settings/keys>; pricing at
<https://www.anthropic.com/pricing>. One suggestion:
`claude-3-5-haiku-latest`.

```yaml
connectors:
  llm:
    provider: "anthropic"
    api_key_env: "MIRAGE_LLM_API_KEY"
    model: "claude-3-5-haiku-latest"
```

### Google Gemini

Create a key in Google AI Studio at <https://aistudio.google.com/apikey>;
pricing at <https://ai.google.dev/gemini-api/docs/pricing>. One
suggestion: `gemini-2.0-flash`.

```yaml
connectors:
  llm:
    provider: "gemini"
    api_key_env: "MIRAGE_LLM_API_KEY"
    model: "gemini-2.0-flash"
```

### Groq

Create a key at <https://console.groq.com/keys>; pricing at
<https://groq.com/pricing/>. One suggestion: `llama-3.1-8b-instant`.

```yaml
connectors:
  llm:
    provider: "groq"
    api_key_env: "MIRAGE_LLM_API_KEY"
    model: "llama-3.1-8b-instant"
```

### Mistral

Create a key on La Plateforme at
<https://console.mistral.ai/api-keys>; pricing at
<https://mistral.ai/pricing>. One suggestion: `mistral-small-latest`.

```yaml
connectors:
  llm:
    provider: "mistral"
    api_key_env: "MIRAGE_LLM_API_KEY"
    model: "mistral-small-latest"
```

### OpenRouter

OpenRouter fronts many providers behind one OpenAI-compatible API. Create
a key at <https://openrouter.ai/settings/keys>; pricing at
<https://openrouter.ai/pricing>. One suggestion (a `:free`-tagged open
model): `meta-llama/llama-3.1-8b-instruct:free`.

```yaml
connectors:
  llm:
    provider: "openrouter"
    api_key_env: "MIRAGE_LLM_API_KEY"
    model: "meta-llama/llama-3.1-8b-instruct:free"
```

### Ollama

Run models locally: install from <https://ollama.com>, `ollama pull` a
model, and point the analyst at the loopback. No key, no account, no
network egress. One suggestion: `llama3.2`.

```yaml
connectors:
  llm:
    provider: "ollama"
    model: "llama3.2"
```

### Custom endpoints

Anything that speaks the OpenAI-compatible chat-completions surface — a
self-hosted gateway, a proxy, an internal deployment — with `base_url`
required and a key variable only if your endpoint wants one.

```yaml
connectors:
  llm:
    provider: "custom"
    base_url: "https://llm-gateway.internal.example.com/v1"
    api_key_env: "MIRAGE_LLM_API_KEY"
    model: "your-model"
```

## The free paths

Free tiers change, limits change, and "free" can mean rate limits or data
retention you did not expect — treat this section as a map, not a
contract, and check each provider's pricing page (linked above) before
relying on it. As of late 2026:

- **Groq** — a free tier with fast open models; generous enough that a
  summary-per-ban workload sits comfortably inside it for most sites.
- **Google AI Studio / Gemini API** — a free tier for the Gemini models;
  the same key you might already use for other tooling.
- **Mistral La Plateforme** — a free tier; account verification is
  required before the API key works.
- **OpenRouter** — many models are tagged `:free`; the tag, not the
  model, is what to look for.
- **Ollama** — local, so free in the way software on your own machine is
  free: no key, no account, no egress, loopback only.

Mirage works with all of them for one plain reason: the wire format is the
OpenAI-compatible chat-completions surface they all expose, and the
connector speaks only that.

## Trying it

1. **Validate the config:** `mirage doctor --config mirage.yaml` (see the
   [CLI reference]({{ site.baseurl }}/reference/cli.html)). When the `llm`
   block is set, doctor's `llm` check reports the provider, the model and
   whether the named environment variable is present. A missing key is a
   **warning**, not a failure — the analyst is post-decision and
   fail-open, so an unset variable degrades to "no summaries", never to
   "serve refuses to boot".
2. **Earn a ban.** The analyst fires on enforcement, not on verdicts:
   climb the [mode ladder]({{ site.baseurl }}/guide/modes.html) to an
   armed `protect` config (mode `protect` plus
   `enforcement.enabled: true`), send the demo attack traffic from a
   second machine the way [getting
   started]({{ site.baseurl }}/guide/getting-started.html) shows, and let
   a session trip a high-confidence signal — a honeytoken replayed from a
   served decoy is the surest ban (worked example W4 in the [signal
   spec]({{ site.baseurl }}/spec/SIGNALS.html)).
3. **Read the summary.** When the ban applies, the analyst posts the
   enforcement event and logs the model's short summary in the `serve`
   log at INFO level, alongside the enforcement record it explains. The
   [operations runbook]({{ site.baseurl }}/guide/operations.html) covers
   where enforcement output lives.

## Security notes

- **Prompt data leaves your host.** The event the model summarizes is
  built from the enforcement record, which includes sanitized
  attacker-derived strings (I7 escaping applies). Pick a provider you
  trust and review its data-retention terms — **free tiers may retain or
  train on prompt data.**
- **Scope the key minimally.** A chat-completions key for one project,
  not an account-wide master key; the analyst needs one endpoint.
- **Ollama keeps everything on-host** — loopback, no egress, no key. When
  the retention question matters, that is the answer.
- **The key lives only in an environment variable (I11).** `mirage.yaml`
  carries the variable's *name*; the value never appears in the config
  file, in logs, or in error messages.
- **No amount of provider cleverness changes a verdict.** The analyst
  reads and explains; the deterministic engine decides. That split is the
  invariant (I3), not a preference.
- **The lane caps the wait.** Connector calls ride the enforcement
  fan-out lane, which bounds every call at five seconds — a `timeout_ms`
  above 5000 is effectively capped at the lane deadline. Shorter timeouts
  behave exactly as configured.
