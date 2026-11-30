#!/usr/bin/env python3
"""llm-reviewer: an offline LLM reviewer for Mirage's decision log.

Fetches recent events from the token-guarded console API, rolls them up
per session, and asks a large language model to summarize what happened
and suggest operator follow-up. Read-only: this script issues GETs to
the console and one POST to the LLM endpoint — it never touches a write
endpoint, never revokes or bans, and its output is a report for a human
to act on.

Where this sits in Mirage's LLM architecture: two surfaces, one rule.
The request path is deterministic and stays that way — no model in the
decide loop (see docs/reference/decision-models.md). The in-product
surface is connectors.llm (the post-ban analyst: a fail-open,
after-the-fact summary written at enforcement time; docs/guide/
providers.md). This script is the on-demand surface: operator-run
triage over the recent log, any time, without touching the config.
Both sit after the decision; neither can change one.

Usage:
  python3 review.py --base http://127.0.0.1:8196 --token <dashboard-token> \
      [--limit 300] [--model gpt-4o-mini]

  Environment: OPENAI_API_KEY (required unless --mock-llm),
  MIRAGE_LLM_BASE_URL (default https://api.openai.com — point it at any
  OpenAI-compatible /v1/chat/completions endpoint), MIRAGE_LLM_MODEL.

  --mock-llm: spins a loopback server returning a canned completion and
  runs the whole pipeline against it — the end-to-end plumbing test
  (tools/test_llm_reviewer.sh). No key needed.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import sys
import threading
import urllib.request

MOCK_COMPLETION = {
    "summary": "3 sessions reviewed. One enumeration pattern (8 unknown "
               "paths, throttled at score 45); one clean browsing session; "
               "one decoy-lead follow after a served decoy.",
    "notable_sessions": [
        {"session": "…", "why": "path_enumeration with empty UA — scripted "
         "enumeration, already throttled", "suggestion": "watch for return "
         "from the same /24; no action needed while budgets hold"}
    ],
    "operator_actions": [
        "No enforcement writes suggested: the ladder handled everything."
    ],
}


def fetch_events(base: str, token: str, limit: int) -> list:
    url = f"{base}/api/events?limit={limit}"
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = json.load(resp)
    # /api/events answers a bare JSON array of events.
    return [e for e in (body if isinstance(body, list) else body.get("events", []))
            if isinstance(e, dict)]


def rollup_sessions(events: list) -> dict:
    """Group the event log per session key — the same grouping the
    console's sessions panel shows, but as the LLM will see it."""
    sessions: dict = {}
    for e in events:
        key = e.get("session_key", "?")
        d = e.get("decision") or {}
        s = sessions.setdefault(key, {
            "client_ip": e.get("client_ip", "?"),
            "requests": 0, "verdicts": {}, "signals": {},
            "max_score": 0, "sample_paths": [],
        })
        s["requests"] += 1
        v = d.get("verdict", "?")
        s["verdicts"][v] = s["verdicts"].get(v, 0) + 1
        for sig in d.get("signals", []):
            s["signals"][sig] = s["signals"].get(sig, 0) + 1
        s["max_score"] = max(s["max_score"], d.get("score", 0) or 0)
        if len(s["sample_paths"]) < 5:
            s["sample_paths"].append(e.get("path", "?"))
    return sessions


def build_prompt(sessions: dict) -> tuple:
    system = (
        "You are reviewing the decision log of an anti-scouting proxy. "
        "Each session below already carries the engine's verdicts, scores "
        "and signals — deterministic, evidence-based. Your job is triage "
        "for a human operator: summarize, flag what deserves attention, "
        "suggest follow-up. You are advisory: you cannot and must not "
        "recommend unreviewed enforcement. Answer with ONE JSON object, "
        'no prose outside it: {"summary": str, "notable_sessions": '
        '[{"session": str, "why": str, "suggestion": str}], '
        '"operator_actions": [str]}.'
    )
    user = json.dumps(sessions, indent=1, sort_keys=True)
    return system, user


def call_llm(base_url: str, model: str, system: str, user: str,
             api_key: str, timeout: int = 60) -> dict:
    payload = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": 0.2,
    }).encode()
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/v1/chat/completions", data=payload,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {api_key}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.load(resp)
    content = body["choices"][0]["message"]["content"]
    # The model was told to answer with one JSON object; strip fences if
    # it wrapped them anyway, then parse. A parse failure is reported,
    # never guessed around.
    text = content.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1].rsplit("```", 1)[0].strip()
    return json.loads(text)


class _MockLLM(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        body = json.dumps({"choices": [{"message": {
            "content": json.dumps(MOCK_COMPLETION)}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # keep test output clean
        pass


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", default="http://127.0.0.1:8196")
    ap.add_argument("--token", required=True)
    ap.add_argument("--limit", type=int, default=300)
    ap.add_argument("--model", default=os.environ.get("MIRAGE_LLM_MODEL", "gpt-4o-mini"))
    ap.add_argument("--mock-llm", action="store_true",
                    help="run the pipeline against a loopback mock completion server")
    args = ap.parse_args()

    events = fetch_events(args.base, args.token, args.limit)
    if not events:
        print("llm-reviewer: no events in the window — nothing to review")
        return 0
    sessions = rollup_sessions(events)
    print(f"llm-reviewer: {len(events)} events -> {len(sessions)} sessions "
          f"(verdicts: {sorted({(e.get('decision') or {}).get('verdict') for e in events})})")
    system, user = build_prompt(sessions)

    if args.mock_llm:
        srv = http.server.HTTPServer(("127.0.0.1", 0), _MockLLM)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base_url = f"http://127.0.0.1:{srv.server_address[1]}"
        api_key = "mock-test"
        print(f"llm-reviewer: mock LLM at {base_url}")
    else:
        base_url = os.environ.get("MIRAGE_LLM_BASE_URL", "https://api.openai.com")
        api_key = os.environ.get("OPENAI_API_KEY", "")
        if not api_key:
            print("llm-reviewer: OPENAI_API_KEY not set (or use --mock-llm)")
            return 2

    try:
        report = call_llm(base_url, args.model, system, user, api_key)
    except Exception as e:
        print(f"llm-reviewer: LLM call failed: {e}")
        return 1
    finally:
        if args.mock_llm:
            srv.shutdown()

    print("\n=== LLM review (advisory; no enforcement writes were made) ===")
    print(f"summary: {report.get('summary')}")
    for s in report.get("notable_sessions", []):
        print(f"  notable: {s.get('session')} — {s.get('why')}")
        print(f"           suggestion: {s.get('suggestion')}")
    for a in report.get("operator_actions", []):
        print(f"  action: {a}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
