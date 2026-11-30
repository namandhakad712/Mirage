# Candidate decision models

Example models for `tools/bench_model.py`, the offline evaluation
harness that answers one question: *how close is a candidate decision
model to the Mirage engine on the golden vectors?*

The contract:

```python
class MyModel:
    def decide(self, request: dict) -> dict:
        # request: method, path, client_ip, user_agent, header_count,
        #          has_cookie, ts_ms, allowlisted (+ auth_hint when set)
        return {
            "verdict": "observe" | "decoy_route" | "tag" | "throttle" | "ban",
            "score": int,              # session cumulative after the request
            "reason_code": "SIG-101",  # the highest-weight signal, or SIG-000
            "signals": ["scanner_path", ...],
        }
```

State is the model's own business — the harness re-instantiates it once
per vector case (one session per case, the same discipline the engine
libraries get). Expose `MODEL_FACTORY()` returning a fresh instance, or
an `Engine`-style class.

Run it:

```sh
python3 tools/bench_model.py --reference                              # 100%: the self-test
python3 tools/bench_model.py --module examples/models/random_model.py # what failure looks like
```

## Where LLMs belong

Mirage has three LLM surfaces and one rule — no model in the request
path:

- **`tools/bench_model.py` (here)**: an LLM as a *candidate decision
  model*, scored offline against the labeled corpus. Deterministic
  execution, model judgment — latency cannot hurt and hallucination
  cannot reach enforcement.
- **`connectors.llm`**: the in-product post-ban analyst — a fail-open
  summary written after enforcement, configured per
  [providers](https://namandhakad712.github.io/Mirage/guide/providers.html)
  including the free tiers.
- **`examples/llm-reviewer/`**: on-demand operator triage over the
  decision log.

The decide loop itself stays deterministic and pinned by the vectors;
that position, with sources, is in
[decision models](https://namandhakad712.github.io/Mirage/reference/decision-models.html).
