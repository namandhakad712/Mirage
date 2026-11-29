# mirage-shield-engine

The Python port of the Mirage decision engine: the SIGNALS v1.1.0 scoring,
the verdict ladder and the decoy catalog, in-process, with zero runtime
dependencies (standard library only). The Go core, the Cloudflare Worker
(TypeScript) port and this package produce **identical results on the shared
golden vectors** (`spec/golden-vectors/vectors.json`, 20 cases / 68
requests) — the parity test in `tests/` replays them all, and CI fails on any
divergence.

- Signal spec: <https://namandhakad712.github.io/Mirage/spec/SIGNALS.html>
- Repository: <https://github.com/namandhakad712/Mirage>

The engine is deterministic and synchronous: it never calls the network, disk
or an LLM, and it never enforces. `decide()` scores one request against a
per-IP in-memory session snapshot and returns the verdict — adapters decide
what to do with it. State is process-local and best-effort; durable
enforcement belongs to the Go core.

## Install

```sh
pip install git+https://github.com/namandhakad712/Mirage#subdirectory=packages/mirage-python
```

or from a checkout:

```sh
pip install ./packages/mirage-python
```

## Usage

```python
from mirage_shield_engine import Engine, Request, default_rules

engine = Engine(default_rules())

decision = engine.decide(
    Request(
        method="GET",
        path="/.env",
        client_ip="203.0.113.7",
        user_agent="Mozilla/5.0",
        header_count=8,
        has_cookie=False,
        ts_ms=1780000000000,
    )
)
print(decision.verdict, decision.score, decision.reason_code)
# decoy_route 25 SIG-101

# The decoy_route verdict armed the session: its lead path is now known.
decision = engine.decide(
    Request(
        method="GET",
        path="/storage/logs/laravel-staging.log",
        client_ip="203.0.113.7",
        user_agent="Mozilla/5.0",
        header_count=8,
        has_cookie=False,
        ts_ms=1780000001000,
    )
)
print(decision.verdict, decision.score, [s.id for s in decision.signals])
# ban 65 ['decoy_lead_follow']
```

Adapters that cannot see a field pass the neutral value (`""` user agent,
`auth_hint=""`, `header_count=0`): the signals requiring the field do not
fire. Never-scored identities (allowlisted IPs via `Request.allowlisted`,
verified-bot user agents detected by the engine) observe with no session
state. `Decision.score` is the session cumulative score after the request.

## Parity

Run the conformance suite from the package directory (the test finds the
vectors by walking up the tree to the repository root):

```sh
cd packages/mirage-python
python3 -m pytest -q
```

## Work on it

```sh
python3 -m pip install pytest
python3 -m pytest -q
```

No build step: the package is plain Python. The data snapshot in
`mirage_shield_engine/data.py` is generated from
`packages/mirage-worker/src/generated/data.ts` and must stay byte-identical
to it; the engine never reads data files at runtime.

License: Apache-2.0 (the Go core is AGPL-3.0 — see the repository `LICENSE`
files; this port is a separate, permissively licensed implementation of the
same spec).
