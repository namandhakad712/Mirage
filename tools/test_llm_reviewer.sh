#!/usr/bin/env bash
# test_llm_reviewer.sh — end-to-end test of examples/llm-reviewer
# against a live serve: builds the binary, starts an upstream on :8197
# and mirage on :8195 (dashboard :8196), generates real mixed traffic,
# then runs the reviewer with its mock completion server (no key, no
# network beyond loopback). Run from the repo root or from CI.
set -euo pipefail
cd "$(dirname "$0")/.."

TMP="${TMPDIR:-/tmp}/mirage-llm-reviewer-test"
rm -rf "$TMP" && mkdir -p "$TMP"

# The example config's token marker is public in the repo — replace it
# with a throwaway secret (the same rejection the config gate enforces).
python3 -c "
s = open('mirage.example.yaml').read()
s = s.replace('CHANGE-ME-openssl-rand-hex-32', 'b'*64)
open('$TMP/site.yaml', 'w').write(s)"

go build -o "$TMP/mirage" ./cmd/mirage
python3 -m http.server 8197 --directory "$TMP" >/dev/null 2>&1 &
UP=$!
trap 'kill $UP $SRV 2>/dev/null || true' EXIT
sleep 1

"$TMP/mirage" serve --config "$TMP/site.yaml" --listen 127.0.0.1:8195 \
  --dashboard-addr 127.0.0.1:8196 --upstream http://127.0.0.1:8197 \
  >"$TMP/serve.log" 2>&1 &
SRV=$!
sleep 1

# Mixed traffic: clean browsing, enumeration, scanner hits, decoy follow.
T=$(python3 -c "print('b'*64)")
for p in / / / /pricing /about; do
  curl -s -o /dev/null -A "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0" \
    -H "Cookie: sid=1" "http://127.0.0.1:8195$p"
done
for i in 1 2 3 4 5 6 7 8; do
  curl -s -o /dev/null -A "" "http://127.0.0.1:8195/enumerated/path$i"
done
curl -s -o /dev/null "http://127.0.0.1:8195/.env"
curl -s -o /dev/null -A "sqlmap/1.8.2#stable (http://sqlmap.org)" "http://127.0.0.1:8195/wp-login.php"
# decoy chain: get a decoy served, then follow its lead
curl -s -o /dev/null -A "Mozilla/5.0" "http://127.0.0.1:8195/wp-content/backups-old/dump.sql"

echo "--- events present:"
curl -s -H "Authorization: Bearer $T" "http://127.0.0.1:8196/api/events?limit=200" | python3 -c "
import json, sys
ev = json.load(sys.stdin)
print(f'{len(ev)} events, verdicts:', sorted({e['decision']['verdict'] for e in ev}))"

echo "--- llm-reviewer end-to-end (mock LLM):"
python3 examples/llm-reviewer/review.py \
  --base http://127.0.0.1:8196 --token "$T" --mock-llm
