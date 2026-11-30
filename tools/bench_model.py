#!/usr/bin/env python3
"""bench_model: score a candidate decision model against the Mirage
engine on the golden vectors.

A candidate is a Python module exposing MODEL_FACTORY() -> object with
decide(request: dict) -> dict. It receives the vector request fields
(method, path, client_ip, user_agent, header_count, has_cookie, ts_ms,
allowlisted) in case order and must keep its own session state, exactly
like the engine. Its answer is compared field-by-field with the
reference engine's; anything below 100% agreement is a divergence.

The candidate contract is the request shape the engine libraries
already accept, so a rule system, a research prototype or an
LLM-backed scorer drops in without adapters.

Exit code 0 only on 100% agreement: this is a gate, not a scoreboard.
The sanctioned place for a non-deterministic model (an LLM) is HERE —
offline, against labeled traffic — never in the request path. The
in-product LLM integration (connectors.llm, the post-ban analyst) is a
different, deliberately post-decision surface; see
docs/reference/decision-models.md and docs/guide/providers.md.

Usage:
  python3 tools/bench_model.py --reference            # engine self-test: 100%
  python3 tools/bench_model.py --module examples/models/random_model.py
  python3 tools/bench_model.py --module <path.py | module:attr> [--json out.json]
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "packages" / "mirage-python"))
sys.path.insert(0, str(ROOT / "examples" / "models"))

VECTORS = ROOT / "spec" / "golden-vectors" / "vectors.json"
VERDICTS = ["observe", "decoy_route", "tag", "throttle", "ban"]


def load_candidate(spec: str):
    """spec is 'module:callable', a .py file path exposing MODEL_FACTORY
    (or an Engine-compatible class), or an importable module name."""
    if ":" in spec:
        mod_name, attr = spec.split(":", 1)
        mod = importlib.import_module(mod_name)
        obj = getattr(mod, attr)
        return obj() if callable(obj) else obj
    p = Path(spec)
    if p.suffix == ".py" and p.exists():
        loaded = importlib.util.module_from_spec(
            importlib.util.spec_from_file_location(p.stem, p))
        sys.modules[p.stem] = loaded
        loaded.__dict__["__file__"] = str(p)
        loaded.__spec__.loader.exec_module(loaded)
        for name in ("MODEL_FACTORY", "Engine"):
            if hasattr(loaded, name):
                return getattr(loaded, name)()
        raise SystemExit(f"bench_model: {p} exposes neither MODEL_FACTORY nor Engine")
    mod = importlib.import_module(spec)
    for name in ("MODEL_FACTORY", "Engine"):
        if hasattr(mod, name):
            return getattr(mod, name)()
    raise SystemExit(f"bench_model: {spec} exposes neither MODEL_FACTORY nor Engine")


class _EngineCandidate:
    """The reference engine behind the candidate contract, so the
    harness can bench the engine against itself."""

    def __init__(self):
        from mirage_shield_engine import Engine, default_rules
        self._engine = Engine(default_rules())

    def decide(self, req: dict) -> dict:
        from mirage_shield_engine import Request
        d = self._engine.decide(Request(
            method=req["method"], path=req["path"], client_ip=req["client_ip"],
            user_agent=req.get("user_agent", ""),
            header_count=req.get("header_count", 0),
            has_cookie=req.get("has_cookie", False),
            auth_hint=req.get("auth_hint", ""), ts_ms=req["ts_ms"],
            allowlisted=req.get("allowlisted", False)))
        return {"verdict": d.verdict, "score": d.score,
                "reason_code": d.reason_code, "signals": list(d.signals)}


def main() -> int:
    args = sys.argv[1:]
    if "--module" not in args and "--reference" not in args:
        print(__doc__)
        return 2
    module_spec = (args[args.index("--module") + 1] if "--module" in args
                   else "reference")
    if module_spec == "reference":
        module_spec = str(ROOT / "examples" / "models" / "reference_model.py")
    json_out = args[args.index("--json") + 1] if "--json" in args else None

    vectors = json.loads(VECTORS.read_text())
    cases = vectors["cases"]

    total = agree = 0
    mismatches = []
    confusion = {r: {c: 0 for c in VERDICTS} for r in VERDICTS}
    over_ban = under_ban = 0

    for case in cases:
        # Fresh instances per case: the vectors pin one session per case,
        # so both sides start each case with empty state — the same
        # discipline the engine harnesses apply.
        ref = _EngineCandidate()
        cand = load_candidate(module_spec)
        allowlisted = case.get("allowlisted_ips", [])
        for i, raw in enumerate(case["requests"]):
            # The vectors keep the client on the case, not on each
            # request; the contract handed to candidates carries both.
            req = dict(raw)
            req["client_ip"] = case["client_ip"]
            req["allowlisted"] = case["client_ip"] in allowlisted
            req.setdefault("auth_hint", "")
            total += 1
            want = ref.decide(req)
            got_raw = cand.decide(req)
            got = {"verdict": got_raw.get("verdict"),
                   "score": got_raw.get("score"),
                   "reason_code": got_raw.get("reason_code"),
                   "signals": list(got_raw.get("signals", []))}
            if got == want:
                agree += 1
            else:
                mismatches.append({
                    "case": case["id"], "request": i + 1, "req": req,
                    "engine": want, "candidate": got})
            confusion[want["verdict"]][got["verdict"] or "<none>"] = \
                confusion.get(want["verdict"], {}).get(got["verdict"] or "<none>", 0) + 1
            if (got["verdict"] == "ban") != (want["verdict"] == "ban"):
                if got["verdict"] == "ban":
                    over_ban += 1
                else:
                    under_ban += 1

    pct = 100.0 * agree / total if total else 0.0
    print(f"bench_model: {module_spec}")
    print(f"agreement: {agree}/{total} requests ({pct:.1f}%) across {len(cases)} cases")
    print(f"ban-safety: over-ban {over_ban}, under-ban {under_ban} (candidate vs engine)")
    print("verdict confusion (rows = engine, columns = candidate):")
    print("             " + " ".join(f"{v[:7]:>8}" for v in VERDICTS))
    for r in VERDICTS:
        print(f"  {r[:11]:>11} " + " ".join(
            f"{confusion.get(r, {}).get(c, 0):>8}" for c in VERDICTS))
    for m in mismatches[:5]:
        print(f"  DIVERGE {m['case']} req{m['request']}: engine={m['engine']} "
              f"candidate={m['candidate']}")
    if len(mismatches) > 5:
        print(f"  ... and {len(mismatches) - 5} more")

    if json_out:
        Path(json_out).write_text(json.dumps({
            "module": module_spec, "requests": total, "agreement": agree,
            "percent": pct, "over_ban": over_ban, "under_ban": under_ban,
            "confusion": confusion, "mismatches": mismatches}, indent=2))
        print(f"wrote {json_out}")

    if agree == total:
        print("PASS: candidate is exactly the engine on the golden vectors")
        return 0
    print("FAIL: divergences above — offline evaluation only; a diverging "
          "model never enters the request path")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
