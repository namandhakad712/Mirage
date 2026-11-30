#!/usr/bin/env node
// @mirage-shield/mirage — the `mirage` command.
//
// Runs the platform binary installed by this package's installer
// (install.js; default location ~/.mirage/bin). If the binary is missing —
// npm can skip lifecycle scripts on install, and git-URL installs of the
// engine package ship only the engine plus this file — the shim performs
// the same SHA-256-verified download install.js performs, puts the binary
// in place, and then runs the command you asked for. It prints that it is
// doing so (nothing downloads silently), and MIRAGE_SKIP_DOWNLOAD=1
// refuses it. That is what makes `npm install -g
// github:namandhakad712/Mirage` a complete install even where
// install-time hooks never ran.
//
// This one file must run under two module systems: inside @mirage-shield/mirage
// it is CommonJS, but inside the @mirage-shield/engine tree (whose root
// package.json declares "type": "module") the very same file is parsed as an
// ES module. So it uses only dynamic import() — which both module systems
// accept — and no require/import.meta/module.exports.
//
// Environment knobs (same as install.js):
//   MIRAGE_BIN            run this exact binary instead of the installed one
//   MIRAGE_INSTALL_DIR    where the binary lives (default ~/.mirage/bin)
//   MIRAGE_RELEASES_API   Releases API base
//                         (default https://api.github.com/repos/namandhakad712/Mirage)
//   MIRAGE_VERSION        pin a release for the download, e.g. "0.3.1"
//   MIRAGE_SKIP_DOWNLOAD  "1" — never download; if the binary is missing,
//                         print how to install it and exit 127
//   GITHUB_TOKEN          optional; sent as Authorization: Bearer (never logged)

(async () => {
  "use strict";

  const os = await import("node:os");
  const path = await import("node:path");
  const fs = await import("node:fs");
  const crypto = await import("node:crypto");
  const { spawn } = await import("node:child_process");
  const { Readable, Transform } = await import("node:stream");
  const { pipeline } = await import("node:stream/promises");

  const DEFAULT_API = "https://api.github.com/repos/namandhakad712/Mirage";
  const RELEASES_PAGE = "https://github.com/namandhakad712/Mirage/releases";

  const MAX_ASSET_BYTES = 64 * 1024 * 1024;
  const MAX_CHECKSUM_BYTES = 1024 * 1024;
  const META_TIMEOUT_MS = 6000;
  const DOWNLOAD_TIMEOUT_MS = 30000;

  function resolveBinary() {
    if (process.env.MIRAGE_BIN) return process.env.MIRAGE_BIN;
    const dir = process.env.MIRAGE_INSTALL_DIR || path.join(os.homedir(), ".mirage", "bin");
    return path.join(dir, process.platform === "win32" ? "mirage.exe" : "mirage");
  }

  function howToInstall(bin) {
    console.error("");
    console.error("How to get the mirage CLI:");
    console.error("  re-run this command with the network reachable — the mirage command");
    console.error("  downloads the release binary (SHA-256-verified) on first run; or");
    console.error("  run the shell installer:");
    console.error("    curl -fsSL https://raw.githubusercontent.com/namandhakad712/Mirage/main/tools/install.sh | bash");
    console.error(`  or download a release binary: ${RELEASES_PAGE}`);
  }

  function run(bin) {
    const child = spawn(bin, process.argv.slice(2), { stdio: "inherit" });
    for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
      process.on(sig, () => {
        try { child.kill(sig); } catch { /* already gone */ }
      });
    }
    child.on("error", (err) => {
      console.error(`mirage: could not run ${bin}: ${err.message}`);
      howToInstall(bin);
      process.exit(127);
    });
    child.on("close", (code, signal) => {
      if (code !== null) process.exit(code);
      const num = (os.constants.signals && signal && os.constants.signals[signal]) || 0;
      process.exit(128 + num);
    });
  }

  async function fetchWithTimeout(url, token, timeoutMs) {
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

  // The download half of install.js, restated here. It cannot be shared by
  // require() because the @mirage-shield/engine tree ships this file as the
  // only file of this package — it must stand alone.
  async function bootstrap(installDir, binaryName) {
    const api = process.env.MIRAGE_RELEASES_API || DEFAULT_API;
    const token = process.env.GITHUB_TOKEN || "";
    if (process.env.MIRAGE_SKIP_DOWNLOAD === "1") {
      console.error("mirage CLI download skipped (MIRAGE_SKIP_DOWNLOAD)");
      return null;
    }
    const binPath = path.join(installDir, binaryName);

    const pin = (process.env.MIRAGE_VERSION || "").replace(/^v/, "");
    const metaUrl = pin ? `${api}/releases/tags/v${pin}` : `${api}/releases/latest`;
    let release;
    try {
      const res = await fetchWithTimeout(metaUrl, token, META_TIMEOUT_MS);
      if (!res.ok) throw new Error(`HTTP ${res.status} from the releases API`);
      release = await res.json();
      if (!release || !Array.isArray(release.assets)) throw new Error("release metadata missing its asset list");
    } catch (err) {
      console.error(`mirage: could not reach the releases API (${err.message}).`);
      console.error(`Get the CLI binary manually: ${RELEASES_PAGE}`);
      return null;
    }

    const goOs = { linux: "linux", darwin: "darwin", win32: "windows" }[process.platform];
    const goArch = { x64: "amd64", arm64: "arm64" }[process.arch];
    if (!goOs || !goArch || (goOs === "windows" && goArch !== "amd64")) {
      console.error(`mirage: no release build for ${process.platform}/${process.arch} — see ${RELEASES_PAGE}`);
      return null;
    }
    const version = String(release.tag_name || "").replace(/^v/, "");
    const assetName = `mirage-v${version}-${goOs}-${goArch}${goOs === "windows" ? ".exe" : ""}`;
    const find = (name) => (release.assets || []).find((a) => a && a.name === name);
    const asset = find(assetName);
    const sumsAsset = find("checksums-sha256.txt");
    if (!asset || !sumsAsset) {
      console.error(`mirage: release ${release.tag_name || "(unknown tag)"} is missing "${assetName}" or "checksums-sha256.txt".`);
      console.error(`What exists is listed here: ${RELEASES_PAGE}`);
      return null;
    }

    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "mirage-install-"));
    try {
      const tmpBin = path.join(tmpDir, assetName);
      let bytes;
      let actual;
      try {
        const sumsRes = await fetchWithTimeout(sumsAsset.browser_download_url, token, META_TIMEOUT_MS);
        if (!sumsRes.ok) throw new Error(`HTTP ${sumsRes.status} for checksums-sha256.txt`);
        const checksumText = await sumsRes.text();
        if (checksumText.length > MAX_CHECKSUM_BYTES) throw new Error("checksums-sha256.txt is implausibly large");

        const binRes = await fetchWithTimeout(asset.browser_download_url, token, DOWNLOAD_TIMEOUT_MS);
        if (!binRes.ok) throw new Error(`HTTP ${binRes.status} for ${assetName}`);
        let received = 0;
        const bound = new Transform({
          transform(chunk, _enc, cb) {
            received += chunk.length;
            if (received > MAX_ASSET_BYTES) return cb(new Error(`${assetName} exceeded the ${MAX_ASSET_BYTES}-byte size bound`));
            cb(null, chunk);
          },
        });
        bytes = await pipeline(Readable.fromWeb(binRes.body), bound, fs.createWriteStream(tmpBin)).then(() => received);

        let expected = null;
        for (const raw of checksumText.split(/\r?\n/)) {
          const m = raw.match(/^([0-9a-fA-F]{64})(?: {2}| \*)(.*)$/);
          if (m && m[2].replace(/^\*?/, "") === assetName) { expected = m[1].toLowerCase(); break; }
        }
        if (!expected) throw new Error(`no checksum line for ${assetName} in checksums-sha256.txt`);
        actual = await new Promise((resolve, reject) => {
          const hash = crypto.createHash("sha256");
          fs.createReadStream(tmpBin)
            .on("error", reject)
            .on("data", (c) => hash.update(c))
            .on("end", () => resolve(hash.digest("hex")));
        });
        if (actual !== expected) {
          console.error("checksum mismatch — refusing to install");
          console.error(`  expected ${expected}`);
          console.error(`  actual   ${actual}`);
          console.error(`  asset    ${assetName} from ${release.tag_name}`);
          process.exit(1);
        }

        await fs.promises.mkdir(installDir, { recursive: true });
        await fs.promises.copyFile(tmpBin, binPath);
        if (process.platform !== "win32") await fs.promises.chmod(binPath, 0o755);
      } catch (err) {
        console.error(`mirage: CLI download did not complete (${err.message}).`);
        console.error(`Get the CLI binary manually: ${RELEASES_PAGE}`);
        return null;
      }
      console.error(`mirage: CLI installed ${assetName} from ${release.tag_name} (${bytes} bytes, sha256 ${actual.slice(0, 16)}... verified) -> ${binPath}`);
      return binPath;
    } finally {
      await fs.promises.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  let bin = resolveBinary();
  if (fs.existsSync(bin)) {
    run(bin);
    return;
  }

  console.error(`mirage: CLI binary not found at ${bin} — downloading it from GitHub Releases (first run).`);
  console.error("mirage: set MIRAGE_SKIP_DOWNLOAD=1 to refuse the download.");
  const installDir = process.env.MIRAGE_INSTALL_DIR || path.join(os.homedir(), ".mirage", "bin");
  const binaryName = process.platform === "win32" ? "mirage.exe" : "mirage";
  const installed = await bootstrap(installDir, binaryName);
  if (!installed) {
    console.error(`mirage: no CLI binary at ${bin} — nothing to run.`);
    howToInstall(bin);
    process.exit(127);
  }
  run(installed);
})().catch((err) => {
  console.error(`mirage: the mirage command failed to start (${err && err.message}).`);
  console.error(`Get the CLI binary manually: https://github.com/namandhakad712/Mirage/releases`);
  process.exit(127);
});
