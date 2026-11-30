# @mirage-shield/mirage

The npm one-command installer for the Mirage CLI. `npm install` runs this
package's `install.js` — zero npm dependencies, Node 18+ — which downloads
the platform `mirage` binary from the project's own GitHub Releases,
verifies it against `checksums-sha256.txt` (SHA-256) before it exists
anywhere outside a temp directory, installs it to `~/.mirage/bin` and runs
`mirage version` once to prove it executes. The `mirage` command this
package links runs the binary from there and forwards its exit code.

- Docs: <https://namandhakad712.github.io/Mirage/>
- Install guide: <https://namandhakad712.github.io/Mirage/deploy/install.html>
- Repository: <https://github.com/namandhakad712/Mirage>

## Install

```sh
npm install -g @mirage-shield/mirage
```

Publishing to the npm registry is pending credentials. Straight from the
repository today (the root README documents the same path):

```sh
npm install github:namandhakad712/Mirage
npx mirage init
```

A global `npm i -g github:…` currently fails inside npm itself
(ENOTDIR/EUSAGE on scoped git dependencies, npm 10.8/11.x) — registry
tarballs like this package install globally without that bug, which is
one of the reasons the dedicated package exists.

That path installs the `@mirage-shield/engine` library and links the
`mirage` command. npm ships the command shim (`bin/mirage.js`; bin files
always ship) but not `install.js` (the root `files` list does not include
it), so when the command finds no binary yet it performs this package's
same SHA-256-verified download on first run — printed as it happens, and
refusable with `MIRAGE_SKIP_DOWNLOAD=1`.

## Environment variables

| Variable | Default | Effect |
| --- | --- | --- |
| `MIRAGE_VERSION` | latest | Pin a release, e.g. `0.3.1` |
| `MIRAGE_INSTALL_DIR` | `~/.mirage/bin` | Where the binary goes |
| `MIRAGE_RELEASES_API` | `https://api.github.com/repos/namandhakad712/Mirage` | Releases API base (mirrors, testing) |
| `MIRAGE_SKIP_DOWNLOAD` | unset | `1` skips the download entirely |
| `MIRAGE_BIN` | unset | Run this exact binary instead (`mirage` command only) |
| `GITHUB_TOKEN` | unset | Optional `Authorization: Bearer` for rate limits — sent as a header, never logged |

## Security notes

- Downloads only from the project's own GitHub Releases; the base URL is
  the project's, overridable only by explicit environment variable.
- The SHA-256 is verified against `checksums-sha256.txt` before anything
  is installed; a mismatch is the one hard failure (exit 1, nothing
  installed, temp file deleted).
- Executes no remote code: zero npm dependencies, and the only lifecycle
  script is this package's own installer.
- No telemetry, no phone-home. The installer makes exactly three requests
  (release metadata, `checksums-sha256.txt`, the one platform asset) and
  a single local run of the verified binary (`mirage version`).
- Files go to exactly one place — `~/.mirage/bin` (or
  `MIRAGE_INSTALL_DIR`) — and one temp directory, removed when the
  install finishes. No shell config is touched and nothing is added to
  `PATH` behind your back.

## Offline behavior

A postinstall must not break an install over a network hiccup. If the
releases API or the download cannot be reached, the installer prints a
notice with the manual download URL
(<https://github.com/namandhakad712/Mirage/releases>) and exits 0 — the
install continues, just without the CLI. When npm blocks lifecycle
scripts (`--ignore-scripts`), nothing downloads at install time; the
`mirage` command then offers the same verified download on first run, or
prints how to install manually and exits 127 if it is refused.

## Upgrading

Re-run the installer — `npm install -g @mirage-shield/mirage` again
(`MIRAGE_VERSION=0.3.1 npm install -g @mirage-shield/mirage` pins a
release) — or, in v0.4.0 and newer, let the CLI update itself: `mirage
upgrade` performs the same SHA-256-verified download from GitHub Releases
and replaces the binary atomically. Nothing updates silently — both are
commands you run.

## Tests

Offline by design — a local mock of the releases API, no network:

```sh
npm test
```

License: Apache-2.0.
