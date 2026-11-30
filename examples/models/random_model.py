"""A deliberately weak decision model: decides only from the raw
request, keeps no session state, and maps a hash of the path to a
verdict by alphabet position. It exists so `bench_model` has something
to catch: run it and watch the confusion matrix and the divergence list
fill up. A real candidate replaces this logic — the contract (decide
returns the four answer fields, state kept internally) stays.

The engine's verdict ladder is the rubric; a candidate's answers must
use the five verdicts with a reason code and the session-cumulative
score.
"""
import hashlib

VERDICTS = ["observe", "decoy_route", "tag", "throttle", "ban"]
_SIGNALS = {"/.env": "scanner_path", "/wp-login": "ua_missing", "curl": "tooling_curl"}


class RandomModel:
    def __init__(self, seed: str = "r16"):
        self._seed = seed

    def decide(self, req: dict) -> dict:
        # Deterministic pseudo-random per request: the harness must stay
        # reproducible even when the model is nonsense.
        h = int(hashlib.sha256(
            f"{self._seed}:{req['path']}:{req['ts_ms']}".encode()).hexdigest(), 16)
        verdict = VERDICTS[h % len(VERDICTS)]
        signal = next((s for p, s in _SIGNALS.items() if p in req["path"]), None)
        return {
            "verdict": verdict,
            "score": h % 100,
            "reason_code": "SIG-101" if signal else "SIG-000",
            "signals": [signal] if signal else [],
        }


def MODEL_FACTORY():
    return RandomModel()
