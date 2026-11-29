#!/usr/bin/env python3
"""Cross-engine fuzz agreement (the R12 accuracy gate).

Generates a seeded random request corpus — scanner paths, decoy paths,
leads, protected routes, enumerations, curl/libcurl/sqlmap/bot UAs,
sparse headers, missing cookies, dot-segment attacks, trailing slashes,
allowlisted clients — then replays the WHOLE corpus through three
engines:

  Go          tools/fuzzengine (internal/detect, the core)
  TypeScript  tools/fuzzengine.mjs (packages/mirage-worker, the edge port)
  Python      tools/fuzzengine.py (packages/mirage-python, the library)

and requires verdict, cumulative score, fired-signal list (in evaluation
order) and reason code to be IDENTICAL on every request. The golden
vectors pin 100 hand-computed requests; this gate holds the same
agreement on arbitrary traffic in between. Any divergence is a spec bug
by definition: three implementations wrote the same behavior only if
the behavior is actually specified.

Usage: python3 tools/fuzz_crosscheck.py [--seed N] [--sessions N]
       [--requests-per-session N]
"""
import argparse
import json
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

UA_POOL = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "curl/8.5.0",
    "libcurl/8.5.0",
    "sqlmap/1.8.2#stable (http://sqlmap.org)",
    "python-requests/2.31",
    "Go-http-client/2.0",
    "Wget/1.21.4 (linux-gnu)",
    "",
    "scrapy-project-rotation/2.11",
]

PATH_POOL = [
    "/", "/about", "/pricing", "/blog", "/contact",
    "/.env", "/.env.local", "/.git/config", "/.git/HEAD",
    "/wp-config.php.bak", "/backup.sql", "/db.sql", "/.htpasswd",
    "/wp-login.php", "/wp-admin/", "/checkout", "/cart", "/api/v1/users",
    "/admin/login", "/phpmyadmin-old", "/pma-old/",
    "/storage/logs/laravel-staging.log",
    "/a/../.env", "/..%2f..%2f.env", "/.env/",
    "/vendor/phpunit", "/cgi-bin/", "/teapot",
]

AUTH_HINTS = ["", "", "", "", "", "Bearer mrg_not_a_real_token", "password=hunter2"]

TS_BASE = 1_780_000_000_000


def gen_corpus(rng, sessions, per_session):
    requests = []
    for s in range(sessions):
        client = f"203.0.113.{rng.randrange(1, 254)}"
        allowlisted = rng.random() < 0.04
        for i in range(per_session):
            path = rng.choice(PATH_POOL)
            if path == "/teapot":  # cheap unique unknowns for enumeration
                path = f"/teapot-{s}-{i}"
            requests.append({
                "method": rng.choice(["GET", "GET", "GET", "POST"]),
                "path": path,
                "client_ip": client,
                "user_agent": rng.choice(UA_POOL),
                "header_count": rng.randrange(2, 13),
                "has_cookie": rng.random() < 0.6,
                "auth_hint": rng.choice(AUTH_HINTS),
                "ts_ms": TS_BASE + s * 100_000 + i * 900,
                "allowlisted": allowlisted,
            })
    return {"requests": requests}


def run(cmd, input_text, cwd=ROOT):
    p = subprocess.run(cmd, input=input_text, cwd=cwd,
                       capture_output=True, text=True, timeout=600)
    if p.returncode != 0:
        print(f"harness failed: {' '.join(cmd)}\n{p.stderr}", file=sys.stderr)
        sys.exit(1)
    return json.loads(p.stdout)["decisions"]


def project(d):
    return (d["verdict"], d["score"], tuple(d["signals"]), d["reason"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261129)
    ap.add_argument("--sessions", type=int, default=120)
    ap.add_argument("--requests-per-session", type=int, default=6)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    corpus = gen_corpus(rng, args.sessions, args.requests_per_session)
    payload = json.dumps(corpus)

    go = run([_go(), "run", "./tools/fuzzengine"], payload)
    ts = run(["node", "tools/fuzzengine.mjs"], payload)
    py = run([sys.executable, "tools/fuzzengine.py"], payload)

    total = len(corpus["requests"])
    mismatches = []
    for i, (g, t, p) in enumerate(zip(go, ts, py)):
        pg, pt, pp = project(g), project(t), project(p)
        if not (pg == pt == pp):
            mismatches.append((i, corpus["requests"][i], pg, pt, pp))
        if not (len(go) == len(ts) == len(py) == total):
            print(f"engine returned {len(go)}/{len(ts)}/{len(py)} decisions for {total} requests",
                  file=sys.stderr)
            sys.exit(1)

    print(f"fuzz: {total} requests, seed {args.seed} — "
          f"go/ts/python {'AGREE' if not mismatches else 'DIVERGE'}")
    if mismatches:
        for i, req, pg, pt, pp in mismatches[:5]:
            print(f"\n  request {i}: {req['method']} {req['path']} "
                  f"UA={req['user_agent'][:30]!r} client={req['client_ip']}")
            print(f"    go  : {pg}")
            print(f"    ts  : {pt}")
            print(f"    py  : {pp}")
        print(f"\n{len(mismatches)} divergent request(s) — a spec gap by definition")
        sys.exit(1)
    print("fuzz: all three engines identical on every request")


def _go():
    for cand in [str(Path.home() / "go-toolchain" / "bin" / "go"), "go"]:
        if Path(cand).exists() or subprocess.run(["which", cand], capture_output=True).returncode == 0:
            return cand
    return "go"


if __name__ == "__main__":
    main()
