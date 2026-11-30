#!/usr/bin/env node
// @mirage-shield/mirage — downloader for the mirage CLI binary.
//
// Downloads the platform binary from the project's own GitHub Releases,
// verifies it against checksums-sha256.txt, installs it to
// MIRAGE_INSTALL_DIR (default ~/.mirage/bin) and runs it once
// (`mirage version`) to prove it executes.
//
// Rules this file lives by:
//   - zero npm dependencies, Node 18+ (global fetch)
//   - a network problem must never fail the library install: every
//     network/IO error prints a notice and exits 0. The only hard failure
//     (exit 1) is a SHA-256 mismatch — shipping an unverified binary is
//     worse than shipping none.
//   - GITHUB_TOKEN is sent as a header and never logged.
//
// Environment knobs (also documented in README.md):
//   MIRAGE_RELEASES_API   Releases API base
//                         (default https://api.github.com/repos/namandhakad712/Mirage)
//   MIRAGE_VERSION        pin a release, e.g. "0.3.1" (default: latest)
//   MIRAGE_INSTALL_DIR    where the binary goes (default ~/.mirage/bin)
//   MIRAGE_SKIP_DOWNLOAD  "1" skips the download entirely
//   GITHUB_TOKEN          optional; sent as Authorization: Bearer (never logged)

"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { Readable, Transform } = require("node:stream");
const { pipeline } = require("node:stream/promises");

const DEFAULT_API = "https://api.github.com/repos/namandhakad712/Mirage";
const RELEASES_PAGE = "https://github.com/namandhakad712/Mirage/releases";
const DOCS_URL = "https://namandhakad712.github.io/Mirage/";
const PROVIDERS_URL = "https://namandhakad712.github.io/Mirage/guide/providers.html";

const MAX_ASSET_BYTES = 64 * 1024 * 1024; // release binaries are a few MB; 64 MiB is the hard ceiling
const MAX_CHECKSUM_BYTES = 1024 * 1024; // checksums-sha256.txt is a few hundred bytes
const META_TIMEOUT_MS = 6000; // release metadata fetch
const DOWNLOAD_TIMEOUT_MS = 30000; // download response headers
const RUN_TIMEOUT_MS = 10000; // `mirage version` verification run

function fetchWithTimeout(url, token, timeoutMs) {
  const headers = {
    "user-agent": "@mirage-shield/mirage installer",
    accept: "application/vnd.github+json",
  };
  if (token) headers.authorization = `Bearer ${token}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  return fetch(url, { headers, signal: controller.signal, redirect: "follow" })
    .finally(() => clearTimeout(timer));
}

// Standard sha256sum line format: "<hex digest>  <filename>" (GNU binary
// mode writes "<hex digest> *<filename>" — both are accepted).
function expectedDigest(checksumText, assetName) {
  for (const raw of checksumText.split(/\r?\n/)) {
    const m = raw.match(/^([0-9a-fA-F]{64})(?: {2}| \*)(.*)$/);
    if (!m) continue;
    const name = m[2].replace(/^\*?/, "");
    if (name === assetName) return m[1].toLowerCase();
  }
  return null;
}

function platformAssetName(platform, arch, version) {
  const goOs = { linux: "linux", darwin: "darwin", win32: "windows" }[platform];
  if (!goOs) return null;
  const goArch = { x64: "amd64", arm64: "arm64" }[arch];
  if (!goArch) return null;
  if (goOs === "windows" && goArch !== "amd64") return null; // windows builds are amd64-only
  return `mirage-v${version}-${goOs}-${goArch}${goOs === "windows" ? ".exe" : ""}`;
}

function findAsset(release, name) {
  for (const asset of release.assets || []) {
    if (asset && asset.name === name) return asset;
  }
  return null;
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    fs.createReadStream(filePath)
      .on("error", reject)
      .on("data", (chunk) => hash.update(chunk))
      .on("end", () => resolve(hash.digest("hex")));
  });
}

// Streams res.body to filePath, aborting if the size bound is exceeded.
function downloadToFile(res, filePath, maxBytes, what) {
  let received = 0;
  const bound = new Transform({
    transform(chunk, _enc, cb) {
      received += chunk.length;
      if (received > maxBytes) return cb(new Error(`${what} exceeded the ${maxBytes}-byte size bound`));
      cb(null, chunk);
    },
  });
  return pipeline(Readable.fromWeb(res.body), bound, fs.createWriteStream(filePath)).then(() => received);
}

function gaveUpNotice(reason) {
  console.log(`mirage: CLI download did not complete (${reason}).`);
  console.log("The library install continues — only the CLI binary was skipped.");
  console.log(`Get the CLI binary manually: ${RELEASES_PAGE}`);
}

function runVersionOnce(binPath, binaryName) {
  return new Promise((resolve) => {
    const done = (out) => resolve((out || "").trim());
    let child;
    try {
      child = spawn(binPath, ["version"], { stdio: ["ignore", "pipe", "pipe"] });
    } catch (err) {
      return done(`(could not run ${binaryName}: ${err.message})`);
    }
    let out = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), RUN_TIMEOUT_MS);
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("error", (err) => {
      clearTimeout(timer);
      done(`(could not run ${binaryName}: ${err.message})`);
    });
    child.on("close", () => {
      clearTimeout(timer);
      done(out);
    });
  });
}

async function main() {
  const api = process.env.MIRAGE_RELEASES_API || DEFAULT_API;
  const token = process.env.GITHUB_TOKEN || "";
  const installDir = process.env.MIRAGE_INSTALL_DIR || path.join(os.homedir(), ".mirage", "bin");
  const binaryName = process.platform === "win32" ? "mirage.exe" : "mirage";
  const binPath = path.join(installDir, binaryName);

  if (process.env.MIRAGE_SKIP_DOWNLOAD === "1") {
    console.log("mirage CLI download skipped (MIRAGE_SKIP_DOWNLOAD)");
    return 0;
  }

  // 1) Release metadata: latest, or the pinned tag.
  const pin = (process.env.MIRAGE_VERSION || "").replace(/^v/, "");
  const metaUrl = pin ? `${api}/releases/tags/v${pin}` : `${api}/releases/latest`;
  let release;
  try {
    const res = await fetchWithTimeout(metaUrl, token, META_TIMEOUT_MS);
    if (!res.ok) throw new Error(`HTTP ${res.status} from the releases API`);
    release = await res.json();
    if (!release || !Array.isArray(release.assets)) throw new Error("release metadata missing its asset list");
  } catch (err) {
    gaveUpNotice(err.message);
    return 0;
  }

  // 2) Platform -> asset name.
  const version = String(release.tag_name || "").replace(/^v/, "");
  const assetName = platformAssetName(process.platform, process.arch, version);
  if (!assetName) {
    console.log(`mirage: no release build for ${process.platform}/${process.arch}.`);
    console.log(`What exists is listed here: ${RELEASES_PAGE}`);
    return 0;
  }
  const asset = findAsset(release, assetName);
  const sumsAsset = findAsset(release, "checksums-sha256.txt");
  if (!asset || !sumsAsset) {
    console.log(`mirage: release ${release.tag_name || "(unknown tag)"} is missing "${assetName}" or "checksums-sha256.txt".`);
    console.log(`What exists is listed here: ${RELEASES_PAGE}`);
    return 0;
  }

  // 3) Download both files to a temp dir, then verify the SHA-256.
  const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "mirage-install-"));
  try {
    const tmpBin = path.join(tmpDir, assetName);
    let checksumText;
    let bytes;
    let actual;
    try {
      const sumsRes = await fetchWithTimeout(sumsAsset.browser_download_url, token, META_TIMEOUT_MS);
      if (!sumsRes.ok) throw new Error(`HTTP ${sumsRes.status} for checksums-sha256.txt`);
      checksumText = await sumsRes.text();
      if (checksumText.length > MAX_CHECKSUM_BYTES) throw new Error("checksums-sha256.txt is implausibly large");

      const binRes = await fetchWithTimeout(asset.browser_download_url, token, DOWNLOAD_TIMEOUT_MS);
      if (!binRes.ok) throw new Error(`HTTP ${binRes.status} for ${assetName}`);
      bytes = await downloadToFile(binRes, tmpBin, MAX_ASSET_BYTES, assetName);

      const expected = expectedDigest(checksumText, assetName);
      if (!expected) throw new Error(`no checksum line for ${assetName} in checksums-sha256.txt`);
      actual = await sha256File(tmpBin);
      if (actual !== expected) {
        // The one hard failure: never install a binary that fails its checksum.
        console.log("checksum mismatch — refusing to install");
        console.log(`  expected ${expected}`);
        console.log(`  actual   ${actual}`);
        console.log(`  asset    ${assetName} from ${release.tag_name}`);
        return 1;
      }
    } catch (err) {
      gaveUpNotice(err.message);
      return 0;
    }

    // 4) Install the verified binary, then prove it runs.
    await fs.promises.mkdir(installDir, { recursive: true });
    await fs.promises.copyFile(tmpBin, binPath);
    if (process.platform !== "win32") await fs.promises.chmod(binPath, 0o755);
    console.log(`mirage CLI installed: ${binPath}`);
    console.log(`  ${assetName} from ${release.tag_name} — ${bytes} bytes, sha256 ${actual.slice(0, 16)}... verified`);

    const versionOut = await runVersionOnce(binPath, binaryName);
    if (versionOut) console.log(`  verified: \`${binaryName} version\` -> ${versionOut.split("\n")[0]}`);
  } finally {
    await fs.promises.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }

  if (!(process.env.PATH || "").split(path.delimiter).includes(installDir)) {
    console.log(`  note: ${installDir} is not on PATH — this package's mirage command runs it for you.`);
  }

  // 5) Next steps.
  console.log("Next steps:");
  console.log("  mirage init");
  console.log("  mirage serve --config mirage.yaml --upstream http://127.0.0.1:9000");
  console.log(`Docs: ${DOCS_URL}`);
  console.log(`Connectors and providers: ${PROVIDERS_URL}`);
  return 0;
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    // An installer bug must not fail the library install either.
    console.log(`mirage: installer hit an unexpected error (${err && err.message}) — install continues.`);
    console.log(`Get the CLI binary manually: ${RELEASES_PAGE}`);
    process.exit(0);
  });
