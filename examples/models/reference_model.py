"""The reference candidate: the Mirage engine itself, wrapped in the
candidate contract. `bench_model --reference` benches this and must
print 100% — the harness's own self-test (a harness that cannot
recognize the engine is broken, not the engine)."""

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "packages" / "mirage-python"))

from mirage_shield_engine import Engine, Request, default_rules  # noqa: E402


class ReferenceModel:
    def __init__(self):
        self._engine = Engine(default_rules())

    def decide(self, req: dict) -> dict:
        d = self._engine.decide(Request(
            method=req["method"], path=req["path"], client_ip=req["client_ip"],
            user_agent=req.get("user_agent", ""),
            header_count=req.get("header_count", 0),
            has_cookie=req.get("has_cookie", False),
            auth_hint=req.get("auth_hint", ""), ts_ms=req["ts_ms"],
            allowlisted=req.get("allowlisted", False)))
        return {"verdict": d.verdict, "score": d.score,
                "reason_code": d.reason_code, "signals": list(d.signals)}


def MODEL_FACTORY():
    return ReferenceModel()
