"use strict";

// The offline mock of the GitHub Releases endpoints, run as its own process.
//
// The tests spawn the installer with spawnSync, which blocks the spawning
// process's event loop — an in-process mock server could never answer. This
// server runs separately, so the installer under test makes real HTTP
// requests that stay on 127.0.0.1. No network is used, and nothing outside
// this machine is contacted.
//
// Usage: node mock-release-server.js [--tamper]
//   /releases/latest, /releases/tags/v0.3.1  -> release JSON (browser_download_url
//                                               points back at this server)
//   /download/<asset>                        -> the fake release binary
//   /download/checksums-sha256.txt           -> sha256sum-format checksums
//   /_requests                               -> JSON log of what was requested
// Prints "MIRAGE_MOCK_PORT=<port>" on stdout once listening; killed by the
// test file. --tamper serves a checksum that does not match the binary.

const http = require("node:http");
const crypto = require("node:crypto");

// Mirrors the platform -> asset-name mapping in install.js and bin/mirage.js.
function assetNameFor(platform, arch) {
  const goOs = { linux: "linux", darwin: "darwin", win32: "windows" }[platform];
  if (!goOs) return null;
  const goArch = { x64: "amd64", arm64: "arm64" }[arch];
  if (!goArch) return null;
  if (goOs === "windows" && goArch !== "amd64") return null;
  return `mirage-v0.3.1-${goOs}-${goArch}${goOs === "windows" ? ".exe" : ""}`;
}

const ASSET_NAME = assetNameFor(process.platform, process.arch);
if (!ASSET_NAME) {
  console.error(`mock release server: no release asset for ${process.platform}/${process.arch}`);
  process.exit(3);
}

// The fake release binary: prints one line, exits 42. The 42 is deliberate —
// the shim tests assert that the child's exact exit code is forwarded.
const BINARY_BYTES = Buffer.from('#!/bin/sh\necho "mirage version mock v0.3.1"\nexit 42\n');
const GOOD_DIGEST = crypto.createHash("sha256").update(BINARY_BYTES).digest("hex");
const BAD_DIGEST = crypto.createHash("sha256").update(Buffer.from("not the shipped bytes")).digest("hex");
const TAMPER = process.argv.includes("--tamper");

const requests = [];
const authorizations = [];

const server = http.createServer((req, res) => {
  requests.push(req.url);
  if (req.headers.authorization) authorizations.push(req.headers.authorization);
  const base = `http://127.0.0.1:${server.address().port}`;
  if (req.url === "/releases/latest" || req.url === "/releases/tags/v0.3.1") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({
      tag_name: "v0.3.1",
      assets: [
        { name: ASSET_NAME, browser_download_url: `${base}/download/${ASSET_NAME}` },
        { name: "checksums-sha256.txt", browser_download_url: `${base}/download/checksums-sha256.txt` },
      ],
    }));
    return;
  }
  if (req.url === `/download/${ASSET_NAME}`) {
    res.writeHead(200, { "content-type": "application/octet-stream" });
    res.end(BINARY_BYTES);
    return;
  }
  if (req.url === "/download/checksums-sha256.txt") {
    const digest = TAMPER ? BAD_DIGEST : GOOD_DIGEST;
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(`${digest}  ${ASSET_NAME}\n${GOOD_DIGEST}  mirage-v0.3.1-other-asset\n`);
    return;
  }
  if (req.url === "/_requests") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ requests, authorizations }));
    return;
  }
  res.writeHead(404, { "content-type": "text/plain" });
  res.end(`not found: ${req.url}`);
});

server.listen(0, "127.0.0.1", () => {
  process.stdout.write(`MIRAGE_MOCK_PORT=${server.address().port}\n`);
});
