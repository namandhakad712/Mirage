#!/usr/bin/env node
// The TypeScript side of the cross-engine fuzz harness
// (tools/fuzz_crosscheck.py): the same request corpus in, the same
// decision projection out. Runs the Worker package's engine — the exact
// code `npm install github:namandhakad712/Mirage` ships.
import { readFileSync } from "node:fs";
import { Engine, defaultRules } from "../packages/mirage-worker/dist/engine.js";

const corpus = JSON.parse(readFileSync(0, "utf8"));
const engine = new Engine(defaultRules());
const decisions = corpus.requests.map((r) => {
  const d = engine.decide({
    method: r.method,
    path: r.path,
    clientIp: r.client_ip,
    userAgent: r.user_agent,
    headerCount: r.header_count,
    hasCookie: r.has_cookie,
    authHint: r.auth_hint ?? "",
    tsMs: r.ts_ms,
    allowlisted: r.allowlisted,
  });
  return {
    verdict: d.verdict,
    score: d.score,
    signals: d.signals.map((s) => s.id),
    reason: d.reasonCode,
  };
});
process.stdout.write(JSON.stringify({ decisions }));
