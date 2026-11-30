package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// GitHub release plumbing, frozen against the real releases (v0.3.0 and
// v0.3.1): tag vX.Y.Z ships assets named mirage-vX.Y.Z-{os}-{arch} (os in
// linux|darwin|windows, arch in amd64|arm64, windows assets end in .exe)
// plus checksums-sha256.txt in standard sha256sum format — one lowercase
// hex digest, two spaces, the filename, per line.
const (
	upgradeDefaultBase = "https://api.github.com"
	upgradeRepo        = "namandhakad712/Mirage"
	upgradeReleasesURL = "https://github.com/namandhakad712/Mirage/releases"
	upgradeChecksums   = "checksums-sha256.txt"

	upgradeMetaTimeout     = 5 * time.Second
	upgradeDownloadTimeout = 5 * time.Minute

	upgradeMaxBinaryBytes   = 64 << 20 // 64 MiB: a release binary, never more
	upgradeMaxChecksumsByte = 1 << 20  // 1 MiB: a text file of digests
	upgradeMaxMetaBytes     = 1 << 20  // 1 MiB: one release's metadata
)

// cmdUpgrade implements `mirage upgrade`: fetch the newest GitHub
// release's metadata, compare it against the stamped build version, and —
// when it is strictly newer — download the platform's release binary,
// verify it against checksums-sha256.txt and atomically replace the
// running executable. Development builds refuse to self-update: a binary
// that does not know which release it is must not guess what to replace
// itself with. --dry-run reports what would be downloaded and replaces
// nothing.
func cmdUpgrade(args []string) int {
	fs, help := newFlagSet("mirage upgrade", "mirage upgrade [--dry-run]")
	dryRun := fs.Bool("dry-run", false, "report the newer release, asset and target path without downloading or replacing anything")
	fs, code := parseFlags(fs, help, args)
	if fs == nil {
		return code
	}
	if code := extraArgs(fs); code != exitOK {
		return code
	}
	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "mirage upgrade: locate the running executable: %v\n", err)
		return exitFail
	}
	// The base is overridable so tests (and private GitHub Enterprise
	// mirrors) never need the real GitHub.
	base := os.Getenv("MIRAGE_UPGRADE_BASE")
	if base == "" {
		base = upgradeDefaultBase
	}
	// No client-wide timeout: the metadata requests carry a 5s context
	// and the binary download a generous bounded one, so each phase is
	// bounded by exactly its own budget.
	if err := upgradeExecutable(exePath, &http.Client{}, base, version, *dryRun, stdout); err != nil {
		fmt.Fprintf(stderr, "mirage upgrade: %v\n", err)
		return exitFail
	}
	return exitOK
}

// ghRelease is the subset of the releases/latest payload the upgrade
// consumes.
type ghRelease struct {
	TagName string    `json:"tag_name"`
	Assets  []ghAsset `json:"assets"`
}

// ghAsset is one downloadable release file.
type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// upgradeExecutable checks the newest release and, unless dryRun,
// replaces the file at exePath with the checksum-verified release binary.
// It is the testable core of `mirage upgrade`: every input is injectable
// so tests exercise a copy of a dummy binary, never the test binary
// itself. Progress lines go to out; failures come back as errors for the
// command layer to report.
func upgradeExecutable(exePath string, client *http.Client, baseURL, curVersion string, dryRun bool, out io.Writer) error {
	cur, ok := parseSemver(curVersion)
	if !ok {
		return fmt.Errorf("this build reports version %q, which is not a release version — self-update serves stamped release binaries only; install with `go install github.com/namandhakad712/Mirage/cmd/mirage@latest` or download from %s",
			curVersion, upgradeReleasesURL)
	}
	rel, err := fetchLatestRelease(client, baseURL)
	if err != nil {
		return err
	}
	latest, ok := parseSemver(rel.TagName)
	if !ok {
		return fmt.Errorf("latest release tag %q is not a semantic version", rel.TagName)
	}
	if compareSemver(latest, cur) <= 0 {
		fmt.Fprintf(out, "already at the latest release (%s)\n", curVersion)
		return nil
	}
	asset := upgradeAssetName(rel.TagName)
	if asset == "" {
		return fmt.Errorf("no release binary for %s/%s in %s — download from %s",
			runtime.GOOS, runtime.GOARCH, rel.TagName, upgradeReleasesURL)
	}
	if dryRun {
		fmt.Fprintf(out, "dry-run: would upgrade %s → %s\n", curVersion, rel.TagName)
		fmt.Fprintf(out, "asset %s\n", asset)
		fmt.Fprintf(out, "target %s\n", exePath)
		return nil
	}

	sumsURL, err := assetURL(rel, upgradeChecksums)
	if err != nil {
		return err
	}
	binURL, err := assetURL(rel, asset)
	if err != nil {
		return fmt.Errorf("%v — download from %s", err, upgradeReleasesURL)
	}
	sums, err := fetchBounded(client, sumsURL, upgradeMaxChecksumsByte)
	if err != nil {
		return err
	}
	want, err := checksumFor(string(sums), asset)
	if err != nil {
		return err
	}

	// The new binary lands in a temp file in the executable's own
	// directory: os.Rename over it afterwards is then atomic, and a crash
	// anywhere below leaves the running binary untouched (the same
	// discipline as the deny map's rewrites).
	tmp, err := os.CreateTemp(filepath.Dir(exePath), ".mirage-upgrade-*")
	if err != nil {
		return fmt.Errorf("create temp file next to %s: %w", exePath, err)
	}
	tmpPath := tmp.Name()
	// Best-effort cleanup: after a successful rename the path no longer
	// exists and this is a no-op; on any failure the temp file is gone.
	defer func() { _ = os.Remove(tmpPath) }()

	got, err := downloadVerified(client, binURL, asset, tmp)
	if err == nil {
		// Sync before the checksum verdict so a verified binary is a
		// fully written one.
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("checksum mismatch — refusing: %s did not match %s (expected sha256 %s, got %s); the download was discarded",
			asset, upgradeChecksums, want, got)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return fmt.Errorf("make the new binary executable: %w", err)
	}
	if err := replaceExecutable(exePath, tmpPath, out); err != nil {
		return err
	}
	fmt.Fprintf(out, "upgraded %s → %s (sha256 verified)\n", curVersion, rel.TagName)
	fmt.Fprintf(out, "%s\n", exePath)
	return nil
}

// fetchLatestRelease reads the newest release's metadata: one GET
// {base}/repos/{repo}/releases/latest, bounded at 5s. GITHUB_TOKEN, when
// set, rides along as the Authorization header — and is never logged
// (I11).
func fetchLatestRelease(client *http.Client, baseURL string) (ghRelease, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upgradeMetaTimeout)
	defer cancel()
	url := strings.TrimRight(baseURL, "/") + "/repos/" + upgradeRepo + "/releases/latest"
	req, err := upgradeRequest(ctx, url)
	if err != nil {
		return ghRelease{}, fmt.Errorf("build release request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return ghRelease{}, fmt.Errorf("fetch latest release: %w", err)
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return ghRelease{}, fmt.Errorf("fetch latest release: status %d", resp.StatusCode)
	}
	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, upgradeMaxMetaBytes)).Decode(&rel); err != nil {
		return ghRelease{}, fmt.Errorf("parse latest release: %w", err)
	}
	return rel, nil
}

// upgradeRequest builds a GET with the optional GitHub token attached.
// The token lives in the header only and never in an error or log line
// (I11).
func upgradeRequest(ctx context.Context, url string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if tok := os.Getenv("GITHUB_TOKEN"); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return req, nil
}

// fetchBounded downloads url fully into memory, refusing more than max
// bytes.
func fetchBounded(client *http.Client, url string, max int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upgradeDownloadTimeout)
	defer cancel()
	req, err := upgradeRequest(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", filepath.Base(url), err)
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: status %d", filepath.Base(url), resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", filepath.Base(url), err)
	}
	if int64(len(data)) >= max {
		return nil, fmt.Errorf("download %s: exceeds the %d MiB bound", filepath.Base(url), max>>20)
	}
	return data, nil
}

// downloadVerified streams the asset at url into tmp while hashing it,
// capped at the binary bound. The hash is returned, not trusted: the
// caller compares it against the release's checksums file.
func downloadVerified(client *http.Client, url, name string, tmp *os.File) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upgradeDownloadTimeout)
	defer cancel()
	req, err := upgradeRequest(ctx, url)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", name, err)
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: status %d", name, resp.StatusCode)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, upgradeMaxBinaryBytes+1))
	if err != nil {
		return "", fmt.Errorf("download %s: %w", name, err)
	}
	if n > upgradeMaxBinaryBytes {
		return "", fmt.Errorf("download %s: exceeds the %d MiB bound", name, upgradeMaxBinaryBytes>>20)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// drainAndCloseBody discards a bounded prefix of a response body (keeping
// the connection reusable) and closes it, ignoring errors — the response
// is being abandoned either way.
func drainAndCloseBody(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 8<<10))
	_ = body.Close()
}

// assetURL finds one asset's download URL by exact filename.
func assetURL(rel ghRelease, name string) (string, error) {
	for _, a := range rel.Assets {
		if a.Name == name {
			if a.BrowserDownloadURL == "" {
				return "", fmt.Errorf("release asset %s carries no download URL", name)
			}
			return a.BrowserDownloadURL, nil
		}
	}
	return "", fmt.Errorf("release %s carries no %s asset", rel.TagName, name)
}

// checksumFor parses sha256sum format — one hex digest, two spaces, the
// filename, per line — and returns the digest recorded for name exactly.
func checksumFor(sums, name string) (string, error) {
	for _, line := range strings.Split(sums, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		digest, file, ok := strings.Cut(line, "  ")
		if !ok {
			continue // not a sha256sum line; the exact-name match is what counts
		}
		if file == name {
			return digest, nil
		}
	}
	return "", fmt.Errorf("no checksum for %s in %s — refusing to install an unverifiable binary", name, upgradeChecksums)
}

// upgradeAssetName computes the release asset filename for the running
// platform (see assetNameFor for the naming rule and its bounds).
func upgradeAssetName(tag string) string {
	return assetNameFor(runtime.GOOS, runtime.GOARCH, tag)
}

// assetNameFor computes the release asset filename for one platform:
// mirage-vX.Y.Z-{os}-{arch}, with a .exe suffix on windows. os is one of
// linux|darwin|windows and arch one of amd64|arm64 — the asset
// combinations the releases ship; anything else (empty) means the
// platform has no release binary.
func assetNameFor(goos, goarch, tag string) string {
	switch goos {
	case "linux", "darwin", "windows":
	default:
		return ""
	}
	switch goarch {
	case "amd64", "arm64":
	default:
		return ""
	}
	name := fmt.Sprintf("mirage-%s-%s-%s", tag, goos, goarch)
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// replaceExecutable atomically installs the verified new binary (newPath,
// already mode 0755) over exePath. On windows a running executable cannot
// be renamed over, so the old one moves aside first — target → .old,
// new → target, remove .old. A locked .old (the old process still holds
// it mapped) is left behind with a note: the upgrade itself is already
// complete at that point.
func replaceExecutable(exePath, newPath string, out io.Writer) error {
	if runtime.GOOS != "windows" {
		return os.Rename(newPath, exePath)
	}
	old := exePath + ".old"
	if err := os.Rename(exePath, old); err != nil {
		return fmt.Errorf("move the running executable aside: %w", err)
	}
	if err := os.Rename(newPath, exePath); err != nil {
		// Put the old binary back: never leave the machine without one.
		if rerr := os.Rename(old, exePath); rerr != nil {
			return fmt.Errorf("install the new executable: %v (and restoring the old one failed: %v — both may be at %s.old)", err, rerr, exePath)
		}
		return fmt.Errorf("install the new executable: %w", err)
	}
	if err := os.Remove(old); err != nil {
		fmt.Fprintf(out, "note: could not remove %s (likely locked by the still-running old process) — delete it after the restart\n", old)
	}
	return nil
}

// parseSemver reads a dotted numeric triple with an optional leading "v"
// (exactly three components, no suffixes): the shape the Makefile stamps
// into release builds. Anything else — "dev", "none", a dirty
// git-describe like v0.3.1-5-g9c4f2e1 — is not a release version.
func parseSemver(s string) ([3]int, bool) {
	parts := strings.Split(strings.TrimPrefix(s, "v"), ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var v [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		v[i] = n
	}
	return v, true
}

// compareSemver orders two triples: -1, 0 or 1.
func compareSemver(a, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}
