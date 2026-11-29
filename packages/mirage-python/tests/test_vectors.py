"""THE parity gate: replay spec/golden-vectors/vectors.json against the
Python engine and require EXACT agreement with the hand-computed
expectations (signals in order, verdict, cumulative score, reason code, ban
TTL on ban). A fresh Engine is created per case so session state never leaks
between cases, and each case's requests are fed to decide() in order — the
same harness discipline as the TypeScript port's engine.vectors.test.ts.

The vectors live at the repository root; this file finds them by walking up
the tree so the suite works from the package directory (and from a checkout
anywhere inside the repo). The ``x_forwarded_for`` field some requests carry
is deliberately ignored: the engine trusts ``client_ip`` only (I6 — an
untrusted peer cannot frame an innocent address).
"""

import json
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

import pytest

from mirage_shield_engine import Engine, Request, default_rules

#: Spec-pinned session-key anchors (SIGNALS §2, HAND-COMPUTED v02/v20):
#: sha256("203.0.113.7") and sha256("198.51.100.5") truncated to 32 hex
#: chars. v20's spoofed X-Forwarded-For must never change identity.
ANCHOR_SESSION_KEYS: Dict[str, str] = {
    "v02-scanner-path": "fec52565aa0cf18f57d7cf5b3ac72850",
    "v20-ip-spoof-rejected": "8959edf6884f2c2e223a9319e83a6982",
}


def _find_vectors() -> Path:
    """Walk up from this file until spec/golden-vectors/vectors.json appears."""
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "spec" / "golden-vectors" / "vectors.json"
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "spec/golden-vectors/vectors.json not found in any ancestor of "
        f"{__file__} — run the tests from a checkout of the Mirage repository"
    )


VECTORS: Dict[str, Any] = json.loads(_find_vectors().read_text(encoding="utf-8"))


def _cases() -> List[Dict[str, Any]]:
    return VECTORS["cases"]


def _requests_of(case: Dict[str, Any]) -> Iterator[Tuple[int, Dict[str, Any], Dict[str, Any]]]:
    """Yield (1-based index, request, expectation) pairs, checking alignment."""
    requests: List[Dict[str, Any]] = case["requests"]
    expected: List[Dict[str, Any]] = case["expected"]
    assert len(requests) == len(expected), (
        f"{case['id']}: {len(requests)} requests but {len(expected)} expectations"
    )
    for i, (req, exp) in enumerate(zip(requests, expected), start=1):
        yield i, req, exp


def _to_request(req: Dict[str, Any], client_ip: str, allowlisted: bool) -> Request:
    """Map a vector request onto the engine Request. ``x_forwarded_for`` and
    other unknown fields are ignored (I6)."""
    return Request(
        method=req["method"],
        path=req["path"],
        client_ip=client_ip,
        user_agent=req["user_agent"],
        header_count=req["header_count"],
        has_cookie=req["has_cookie"],
        ts_ms=req["ts_ms"],
        auth_hint=req.get("auth_hint", ""),
        allowlisted=allowlisted,
    )


def _is_allowlisted(case: Dict[str, Any]) -> bool:
    """Allowlist matching: compare the client IP against the address part of
    each allowlisted_ips entry ("192.0.2.50/32" -> "192.0.2.50")."""
    client_ip = case["client_ip"]
    return any(entry.split("/")[0] == client_ip for entry in case["allowlisted_ips"])


def test_corpus_shape() -> None:
    """The full conformance corpus, exactly as pinned by the spec."""
    assert VECTORS["spec_version"] == "1.1.1"
    assert VECTORS["protocol_version"] == "1"
    assert len(_cases()) == 27
    assert sum(len(c["requests"]) for c in _cases()) == 100


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["id"])
def test_case_parity(case: Dict[str, Any]) -> None:
    """One fresh Engine per case; requests in order; every per-request
    expectation (signals, verdict, cumulative score, reason code) plus the
    structural invariants (ban TTL, request-score consistency, spec version,
    anchored session keys) must hold exactly."""
    engine = Engine(default_rules())
    allowlisted = _is_allowlisted(case)
    anchor_key = ANCHOR_SESSION_KEYS.get(case["id"])

    for i, req, expected in _requests_of(case):
        decision = engine.decide(_to_request(req, case["client_ip"], allowlisted))
        label = f"{case['id']} request {i} ({req['method']} {req['path']})"

        # Rich diffs: compare the full shapes, not just booleans.
        assert {
            "signals": [s.id for s in decision.signals],
            "verdict": decision.verdict,
            "score": decision.score,
            "reason_code": decision.reason_code,
        } == {
            "signals": expected["signals"],
            "verdict": expected["verdict"],
            "score": expected["score"],
            "reason_code": expected["reason_code"],
        }, f"{label}: decision diverges from the golden vector"

        # ban_ttl_ms is set only on ban verdicts (SIGNALS §8).
        assert decision.ban_ttl_ms == (1_800_000 if expected["verdict"] == "ban" else None), label

        # Internal consistency: the recorded score is the cumulative score
        # after this request, and the request score is the sum of the fired
        # weights.
        assert decision.request_score == sum(s.weight for s in decision.signals), label
        assert decision.spec_version == "1.1.1", label

        if anchor_key is not None:
            # The two spec-pinned anchors (I6: the spoofed X-Forwarded-For in
            # v20 must never change identity).
            assert decision.session_key == anchor_key, label
