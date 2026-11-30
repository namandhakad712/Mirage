"use strict";

// Offline tests for @mirage-shield/mirage: install.js (the downloader) and
// bin/mirage.js (the command shim). Everything runs against a local mock of
// the GitHub Releases API and its download endpoints — no network, no npm
// dependencies. The mock runs as its own process (mock-release-server.js),
// because the installer under test is spawned with spawnSync, which blocks
// this process's event loop: an in-process server could never answer. The
// fake "release binary" is a tiny shell script, so these tests require a
// POSIX shell and are skipped on Windows.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const PKG_DIR = path.join(__dirname, "..");
const INSTALL_JS = path.join(PKG_DIR, "install.js");
const BIN_JS = path.join(PKG_DIR, "bin", "mirage.js");
const MOCK_SERVER_JS = path.join(__dirname, "mock-release-server.js");
const RELEASES_PAGE = "https://github.com/namandhakad712/Mirage/releases";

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
const CAN_DOWNLOAD = Boolean(ASSET_NAME) && process.platform !== "win32";

// The fake release binary the mock serves: prints one line, exits 42. The 42
// is deliberate — the shim tests assert the child's exact exit code is
// forwarded, and install.js must not care about the code, only the output.
const BINARY_BYTES = Buffer.from('#!/bin/sh\necho "mirage version mock v0.3.1"\nexit 42\n');

// Start one mock server (optionally serving a tampered checksum) and resolve
// once it prints its listening port.
async function startMockServer(args) {
  const child = spawn(process.execPath, [MOCK_SERVER_JS, ...args], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  const port = await new Promise((resolve, reject) => {
    let buf = "";
    const onData = (d) => {
      buf += d;
      const m = buf.match(/^MIRAGE_MOCK_PORT=(\d+)$/m);
      if (m) {
        child.stdout.off("data", onData);
        resolve(Number(m[1]));
      }
    };
    child.stdout.on("data", onData);
    child.once("exit", (code) => reject(new Error(`mock release server exited early (code ${code})`)));
  });
  return { child, port };
}

let mock; // serves the matching checksum
let tampered; // serves a checksum that does not match the binary

test.before(async () => {
  if (!CAN_DOWNLOAD) return; // no release asset exists for this platform
  [mock, tampered] = await Promise.all([startMockServer([]), startMockServer(["--tamper"])]);
});

test.after(async () => {
  for (const m of [mock, tampered]) if (m) m.child.kill();
  await Promise.all([mock, tampered].filter(Boolean).map((m) => new Promise((r) => m.child.once("exit", r))));
});

// What the mock server has been asked for so far ({ requests, authorizations }).
async function serverLog(m) {
  const res = await fetch(`http://127.0.0.1:${m.port}/_requests`);
  return res.json();
}

function childEnv(overrides) {
  const env = { ...process.env };
  for (const key of ["MIRAGE_RELEASES_API", "MIRAGE_VERSION", "MIRAGE_INSTALL_DIR", "MIRAGE_SKIP_DOWNLOAD", "MIRAGE_BIN", "GITHUB_TOKEN"]) {
    delete env[key];
  }
  return { ...env, ...overrides };
}

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "mirage-pkg-test-"));
}

function runNode(script, args, env) {
  const result = spawnSync(process.execPath, [script, ...args], {
    env,
    encoding: "utf8",
    timeout: 60000,
  });
  return { result, out: `${result.stdout || ""}${result.stderr || ""}` };
}

const downloadTests = { skip: !CAN_DOWNLOAD && "no release asset for this platform" };

test("install.js: downloads the verified binary and exits 0", downloadTests, async () => {
  const installDir = tempDir();
  const token = "ghp_test_token_not_a_real_secret";
  try {
    const { result, out } = runNode(INSTALL_JS, [], childEnv({
      MIRAGE_RELEASES_API: `http://127.0.0.1:${mock.port}`,
      MIRAGE_INSTALL_DIR: installDir,
      GITHUB_TOKEN: token,
    }));
    assert.equal(result.status, 0, out);
    const binPath = path.join(installDir, "mirage");
    assert.ok(fs.existsSync(binPath), "binary was installed");
    assert.deepEqual(fs.readFileSync(binPath), BINARY_BYTES, "installed bytes match the release asset");
    assert.match(out, /mirage CLI installed/);
    assert.match(out, /verified/);
    assert.match(out, /mirage init/);
    const log = await serverLog(mock);
    assert.ok(log.authorizations.some((a) => a === `Bearer ${token}`), "GITHUB_TOKEN was sent as a bearer header");
    assert.ok(!out.includes(token), "the token was never logged");
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("install.js: checksum mismatch is the one hard failure", downloadTests, () => {
  const installDir = tempDir();
  try {
    const { result, out } = runNode(INSTALL_JS, [], childEnv({
      MIRAGE_RELEASES_API: `http://127.0.0.1:${tampered.port}`,
      MIRAGE_INSTALL_DIR: installDir,
    }));
    assert.equal(result.status, 1, out);
    assert.match(out, /checksum mismatch — refusing to install/);
    assert.ok(!fs.existsSync(path.join(installDir, "mirage")), "no binary left behind after a refused install");
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("install.js: unreachable releases API is a soft skip, not a failure", () => {
  const installDir = tempDir();
  try {
    const { result, out } = runNode(INSTALL_JS, [], childEnv({
      MIRAGE_RELEASES_API: "http://127.0.0.1:1",
      MIRAGE_INSTALL_DIR: installDir,
    }));
    assert.equal(result.status, 0, out);
    assert.match(out, /did not complete/);
    assert.ok(out.includes(RELEASES_PAGE), "the manual releases URL is printed");
    assert.ok(!fs.existsSync(path.join(installDir, "mirage")));
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("install.js: MIRAGE_VERSION pin requests the tag endpoint, not latest", downloadTests, async () => {
  const installDir = tempDir();
  const before = (await serverLog(mock)).requests.length;
  try {
    const { result } = runNode(INSTALL_JS, [], childEnv({
      MIRAGE_RELEASES_API: `http://127.0.0.1:${mock.port}`,
      MIRAGE_INSTALL_DIR: installDir,
      MIRAGE_VERSION: "0.3.1",
    }));
    assert.equal(result.status, 0);
    const since = (await serverLog(mock)).requests.slice(before);
    assert.ok(since.includes("/releases/tags/v0.3.1"), "requested the pinned tag endpoint");
    assert.ok(!since.includes("/releases/latest"), "did not request latest");
    assert.ok(fs.existsSync(path.join(installDir, "mirage")));
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("install.js: MIRAGE_SKIP_DOWNLOAD=1 skips with one line", () => {
  const installDir = tempDir();
  try {
    const { result, out } = runNode(INSTALL_JS, [], childEnv({
      MIRAGE_INSTALL_DIR: installDir,
      MIRAGE_SKIP_DOWNLOAD: "1",
    }));
    assert.equal(result.status, 0, out);
    assert.ok(out.includes("mirage CLI download skipped (MIRAGE_SKIP_DOWNLOAD)"));
    assert.ok(!fs.existsSync(path.join(installDir, "mirage")));
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("bin/mirage.js: forwards the child's exit code", { skip: process.platform === "win32" && "needs a POSIX shebang" }, () => {
  const installDir = tempDir();
  try {
    const binPath = path.join(installDir, "mirage");
    fs.writeFileSync(binPath, "#!/bin/sh\nexit 42\n", { mode: 0o755 });
    const { result } = runNode(BIN_JS, ["version"], childEnv({ MIRAGE_INSTALL_DIR: installDir }));
    assert.equal(result.status, 42);
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("bin/mirage.js: MIRAGE_BIN runs the exact binary", { skip: process.platform === "win32" && "needs a POSIX shebang" }, () => {
  const installDir = tempDir();
  try {
    const binPath = path.join(installDir, "custom-mirage");
    fs.writeFileSync(binPath, "#!/bin/sh\nexit 7\n", { mode: 0o755 });
    const { result } = runNode(BIN_JS, ["x"], childEnv({ MIRAGE_BIN: binPath }));
    assert.equal(result.status, 7);
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("bin/mirage.js: exits 127 with install help when the download is refused", { skip: process.platform === "win32" && "needs a POSIX shebang" }, () => {
  const installDir = tempDir();
  try {
    const { result, out } = runNode(BIN_JS, ["version"], childEnv({
      MIRAGE_INSTALL_DIR: installDir,
      MIRAGE_SKIP_DOWNLOAD: "1",
    }));
    assert.equal(result.status, 127);
    assert.match(out, /CLI binary not found/);
    assert.match(out, /How to get the mirage CLI/);
    assert.ok(out.includes(RELEASES_PAGE), "the manual releases URL is printed");
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("bin/mirage.js: exits 127 when offline and the binary is missing", { skip: process.platform === "win32" && "needs a POSIX shebang" }, () => {
  const installDir = tempDir();
  try {
    const { result, out } = runNode(BIN_JS, ["version"], childEnv({
      MIRAGE_INSTALL_DIR: installDir,
      MIRAGE_RELEASES_API: "http://127.0.0.1:1",
    }));
    assert.equal(result.status, 127);
    assert.ok(out.includes(RELEASES_PAGE), "the manual releases URL is printed");
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("bin/mirage.js: bootstraps the verified binary on first run, then runs the command", downloadTests, () => {
  const installDir = tempDir();
  try {
    const { result, out } = runNode(BIN_JS, ["version"], childEnv({
      MIRAGE_RELEASES_API: `http://127.0.0.1:${mock.port}`,
      MIRAGE_INSTALL_DIR: installDir,
    }));
    assert.equal(result.status, 42, "the bootstrapped binary's own exit code is forwarded");
    assert.match(out, /sha256 .* verified/);
    const binPath = path.join(installDir, "mirage");
    assert.ok(fs.existsSync(binPath), "binary was installed");
    assert.deepEqual(fs.readFileSync(binPath), BINARY_BYTES, "installed bytes match the release asset");
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("bin/mirage.js: refuses a tampered checksum while bootstrapping", downloadTests, () => {
  const installDir = tempDir();
  try {
    const { result, out } = runNode(BIN_JS, ["version"], childEnv({
      MIRAGE_RELEASES_API: `http://127.0.0.1:${tampered.port}`,
      MIRAGE_INSTALL_DIR: installDir,
    }));
    assert.equal(result.status, 1);
    assert.match(out, /checksum mismatch — refusing to install/);
    assert.ok(!fs.existsSync(path.join(installDir, "mirage")), "no binary left behind");
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test("bin/mirage.js: also runs inside a \"type\": \"module\" package (the engine tree)", { skip: process.platform === "win32" && "needs a POSIX shebang" }, () => {
  const dir = tempDir();
  try {
    fs.mkdirSync(path.join(dir, "bin"), { recursive: true });
    fs.writeFileSync(path.join(dir, "package.json"), '{"name":"engine-tree-mock","version":"1.0.0","type":"module"}\n');
    fs.copyFileSync(BIN_JS, path.join(dir, "bin", "mirage.js"));
    const binPath = path.join(dir, "fake-mirage");
    fs.writeFileSync(binPath, "#!/bin/sh\nexit 42\n", { mode: 0o755 });
    const { result, out } = runNode(path.join(dir, "bin", "mirage.js"), ["version"], childEnv({ MIRAGE_BIN: binPath }));
    assert.equal(result.status, 42, out);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
