#!/bin/sh
# tools/install.sh — the shell one-command installer for the Mirage CLI.
#
# Downloads the platform `mirage` binary from the project's own GitHub
# Releases, verifies it against checksums-sha256.txt (SHA-256) before it is
# installed anywhere, moves it into MIRAGE_INSTALL_DIR (default
# $HOME/.local/bin), and runs it once (`mirage version`) to prove it
# executes. Nothing is added to PATH silently — if the install directory is
# not on PATH, the exact export line to add is printed instead, and no shell
# config is ever edited.
#
# Needs: sh, curl or wget, and sha256sum or shasum.
# Platforms: linux and darwin (macOS) on amd64 or arm64.
# Docs: https://namandhakad712.github.io/Mirage/deploy/install.html
#
# Environment knobs:
#   MIRAGE_VERSION        pin a release, e.g. "0.3.1" (default: latest)
#   MIRAGE_INSTALL_DIR    where the binary goes (default $HOME/.local/bin)
#   MIRAGE_RELEASES_API   releases API base
#                         (default https://api.github.com/repos/namandhakad712/Mirage)
#   GITHUB_TOKEN           optional bearer token for the releases API — for
#                         rate-limited environments (CI, shared egress);
#                         forwarded, never echoed

set -eu

RELEASES_API_DEFAULT='https://api.github.com/repos/namandhakad712/Mirage'
RELEASES_PAGE='https://github.com/namandhakad712/Mirage/releases'
DOCS_URL='https://namandhakad712.github.io/Mirage/'
PROVIDERS_URL='https://namandhakad712.github.io/Mirage/guide/providers.html'
NPM_PATH='npm install -g github:namandhakad712/Mirage'

VERSION="${MIRAGE_VERSION:-latest}"
INSTALL_DIR="${MIRAGE_INSTALL_DIR:-$HOME/.local/bin}"
API="${MIRAGE_RELEASES_API:-$RELEASES_API_DEFAULT}"

msg() { echo "install.sh: $*"; }
die() { echo "install.sh: $1" >&2; exit "${2:-1}"; }

# --- tooling --------------------------------------------------------------

if command -v curl >/dev/null 2>&1; then
  HAVE_CURL=1
elif command -v wget >/dev/null 2>&1; then
  HAVE_CURL=0
else
  die "needs curl or wget — neither was found. Release binaries: $RELEASES_PAGE
(or install without a shell script at all: $NPM_PATH)"
fi

if command -v sha256sum >/dev/null 2>&1; then
  HAVE_SHA256SUM=1
elif command -v shasum >/dev/null 2>&1; then
  HAVE_SHA256SUM=0
else
  die "needs sha256sum or shasum — neither was found. Release binaries: $RELEASES_PAGE"
fi

# fetch URL -> stdout, following redirects; fails on HTTP errors.
fetch() {
  if [ "$HAVE_CURL" -eq 1 ]; then
    if [ -n "${GITHUB_TOKEN:-}" ]; then
      curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" "$1"
    else
      curl -fsSL "$1"
    fi
  else
    if [ -n "${GITHUB_TOKEN:-}" ]; then
      wget -qO- --header="Authorization: Bearer $GITHUB_TOKEN" "$1"
    else
      wget -qO- "$1"
    fi
  fi
}

# fetch_to URL DEST — same, into a file.
fetch_to() {
  if [ "$HAVE_CURL" -eq 1 ]; then
    if [ -n "${GITHUB_TOKEN:-}" ]; then
      curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" "$1" -o "$2"
    else
      curl -fsSL "$1" -o "$2"
    fi
  else
    if [ -n "${GITHUB_TOKEN:-}" ]; then
      wget -qO --header="Authorization: Bearer $GITHUB_TOKEN" "$2" "$1"
    else
      wget -qO "$2" "$1"
    fi
  fi
}

# sha256_of FILE -> digest on stdout.
sha256_of() {
  if [ "$HAVE_SHA256SUM" -eq 1 ]; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# --- platform -------------------------------------------------------------

os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux) goos=linux ;;
  Darwin) goos=darwin ;;
  *)
    die "unsupported OS '$os' — this installer covers linux and darwin only.
Release binaries are listed here: $RELEASES_PAGE
(and the npm path needs no shell script at all: $NPM_PATH)"
    ;;
esac
case "$arch" in
  x86_64 | amd64) goarch=amd64 ;;
  aarch64 | arm64) goarch=arm64 ;;
  *)
    die "unsupported architecture '$arch' on $os — this installer covers amd64 and arm64 only.
Release binaries are listed here: $RELEASES_PAGE
(and the npm path needs no shell script at all: $NPM_PATH)"
    ;;
esac

# --- release ---------------------------------------------------------------

if [ "$VERSION" = "latest" ]; then
  release_url="$API/releases/latest"
else
  release_url="$API/releases/tags/v${VERSION#v}"
fi

msg "resolving the release ($release_url)"
release_json=$(fetch "$release_url") || die "could not reach the releases API.
Check the connection, or download manually: $RELEASES_PAGE"

tag=$(printf '%s\n' "$release_json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
if [ -z "$tag" ]; then
  die "could not read the release tag from the API response.
Check the connection, or download manually: $RELEASES_PAGE"
fi
version="${tag#v}"
ASSET="mirage-v$version-$goos-$goarch"

# url_for NAME — the browser_download_url of release asset NAME.
url_for() {
  printf '%s\n' "$release_json" \
    | grep -o '"browser_download_url"[^,}]*' \
    | sed -n 's/^"browser_download_url"[[:space:]]*:[[:space:]]*"\(.*\)"$/\1/p' \
    | grep "/$1\$" \
    | head -n 1
}

asset_url=$(url_for "$ASSET" || true)
sums_url=$(url_for "checksums-sha256.txt" || true)
if [ -z "$asset_url" ] || [ -z "$sums_url" ]; then
  die "release $tag has no '$ASSET' or 'checksums-sha256.txt' asset.
What exists is listed here: $RELEASES_PAGE"
fi

# --- download --------------------------------------------------------------

WORKDIR=$(mktemp -d) || die "could not create a temp directory"
trap 'rm -rf "$WORKDIR"' EXIT
trap 'exit 1' INT TERM HUP

msg "downloading $ASSET ($tag)"
fetch_to "$asset_url" "$WORKDIR/$ASSET" || die "could not download $ASSET.
Download manually: $RELEASES_PAGE"
fetch_to "$sums_url" "$WORKDIR/checksums-sha256.txt" || die "could not download checksums-sha256.txt.
Download manually: $RELEASES_PAGE"

# --- verify ---------------------------------------------------------------

expected=$(awk -v f="$ASSET" '{ n = $2; sub(/^\*/, "", n); if (n == f) { print $1; exit } }' "$WORKDIR/checksums-sha256.txt")
if [ -z "$expected" ]; then
  die "checksums-sha256.txt has no line for $ASSET — refusing to install"
fi
actual=$(sha256_of "$WORKDIR/$ASSET")
if [ "$actual" != "$expected" ]; then
  die "checksum mismatch — refusing to install
  expected $expected
  actual   $actual
  asset    $ASSET from $tag"
fi

# --- install ---------------------------------------------------------------

mkdir -p "$INSTALL_DIR" || die "could not create $INSTALL_DIR"
BIN="$INSTALL_DIR/mirage"
mv "$WORKDIR/$ASSET" "$BIN" || die "could not move the binary into $INSTALL_DIR"
chmod 755 "$BIN"

if ! "$BIN" version; then
  die "the installed binary did not run ('$BIN version' exited non-zero)"
fi

msg "installed: $BIN ($ASSET from $tag, sha256 verified)"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo
    msg "note: $INSTALL_DIR is not on your PATH — add it with:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

echo
echo "Next steps:"
echo "  mirage init"
echo "  mirage serve --config mirage.yaml --upstream http://127.0.0.1:9000"
echo "Docs: $DOCS_URL"
echo "Connectors and providers: $PROVIDERS_URL"
