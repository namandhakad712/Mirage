#!/usr/bin/env python3
"""The Python side of the cross-engine fuzz harness
(tools/fuzz_crosscheck.py): the same request corpus in, the same decision
projection out. Runs the mirage-shield-engine package — the exact code
`pip install git+...#subdirectory=packages/mirage-python` ships."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "packages", "mirage-python"))

from mirage_shield_engine import Engine, Request, default_rules

corpus = json.load(sys.stdin)
engine = Engine(default_rules())
decisions = []
for r in corpus["requests"]:
    d = engine.decide(
        Request(
            method=r["method"],
            path=r["path"],
            client_ip=r["client_ip"],
            user_agent=r["user_agent"],
            header_count=r["header_count"],
            has_cookie=r["has_cookie"],
            auth_hint=r.get("auth_hint", ""),
            ts_ms=r["ts_ms"],
            allowlisted=r["allowlisted"],
        )
    )
    decisions.append(
        {
            "verdict": d.verdict,
            "score": d.score,
            "signals": [s.id for s in d.signals],
            "reason": d.reason_code,
        }
    )
print(json.dumps({"decisions": decisions}))
