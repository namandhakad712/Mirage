package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// upgradeFixture serves a fake GitHub release: metadata at the real path
// /repos/namandhakad712/Mirage/releases/latest and the release's assets
// under /download/, exactly the way the upgrade consumes them. downloads
// counts asset fetches so no-op paths can prove they downloaded nothing.
type upgradeFixture struct {
	srv       *httptest.Server
	downloads *atomic.Int32

	mu         sync.Mutex
	files      map[string][]byte
	authHeader string
}

// newUpgradeFixture serves one release whose assets are files.
func newUpgradeFixture(t *testing.T, tag string, files map[string][]byte) *upgradeFixture {
	t.Helper()
	f := &upgradeFixture{
		downloads: &atomic.Int32{},
		files:     files,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/"+upgradeRepo+"/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.authHeader = r.Header.Get("Authorization")
		files := make(map[string][]byte, len(f.files))
		for k, v := range f.files {
			files[k] = v
		}
		f.mu.Unlock()
		assets := make([]ghAsset, 0, len(files))
		for name := range files {
			assets = append(assets, ghAsset{
				Name:               name,
				BrowserDownloadURL: f.srv.URL + "/download/" + name,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ghRelease{TagName: tag, Assets: assets})
	})
	mux.HandleFunc("/download/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/download/")
		f.mu.Lock()
		content, ok := f.files[name]
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		f.downloads.Add(1)
		_, _ = w.Write(content)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// releaseFixture is the standard asset set for tag: the platform's
// release binary and a correct checksums file for it.
func releaseFixture(t *testing.T, tag string, bin []byte) *upgradeFixture {
	t.Helper()
	sum := sha256.Sum256(bin)
	return newUpgradeFixture(t, tag, map[string][]byte{
		upgradeAssetName(tag): bin,
		upgradeChecksums:      []byte(hex.EncodeToString(sum[:]) + "  " + upgradeAssetName(tag) + "\n"),
	})
}

// writeDummyExecutable writes a stand-in executable the tests upgrade in
// place of the real one — the factored function never touches the test
// binary itself.
func writeDummyExecutable(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mirage-copy")
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatalf("write dummy executable: %v", err)
	}
	return path
}

// wantNoUpgradeLeftovers asserts the upgrade left no temp files behind.
func wantNoUpgradeLeftovers(t *testing.T, exePath string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(filepath.Dir(exePath), ".mirage-upgrade-*"))
	if err != nil {
		t.Fatalf("glob temp files: %v", err)
	}
	if len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestUpgradeReplacesCopyWithVerifiedRelease(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho mirage v0.9.9\n")
	f := releaseFixture(t, "v0.9.9", newBin)
	exePath := writeDummyExecutable(t, []byte("old release bytes"))

	var out bytes.Buffer
	if err := upgradeExecutable(exePath, f.srv.Client(), f.srv.URL, "v0.1.0", false, &out); err != nil {
		t.Fatalf("upgrade: %v", err)
	}

	got, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatalf("read upgraded copy: %v", err)
	}
	if !bytes.Equal(got, newBin) {
		t.Fatalf("copy = %q, want the release bytes %q", got, newBin)
	}
	if st, err := os.Stat(exePath); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("copy mode: %v (%v), want 0755", st.Mode().Perm(), err)
	}
	if !strings.Contains(out.String(), "upgraded v0.1.0 → v0.9.9 (sha256 verified)") {
		t.Errorf("stdout %q, want the upgrade line", out.String())
	}
	if !strings.Contains(out.String(), exePath) {
		t.Errorf("stdout %q, want the executable path named", out.String())
	}
	wantNoUpgradeLeftovers(t, exePath)
	if n := f.downloads.Load(); n != 2 {
		t.Errorf("asset downloads = %d, want 2 (checksums and binary)", n)
	}
}

func TestUpgradeTamperedChecksumRefusedOldBytesIntact(t *testing.T) {
	newBin := []byte("new release bytes")
	wrong := sha256.Sum256([]byte("these are not the release bytes"))
	f := newUpgradeFixture(t, "v0.9.9", map[string][]byte{
		upgradeAssetName("v0.9.9"): newBin,
		upgradeChecksums:           []byte(hex.EncodeToString(wrong[:]) + "  " + upgradeAssetName("v0.9.9") + "\n"),
	})
	exePath := writeDummyExecutable(t, []byte("old release bytes"))

	var out bytes.Buffer
	err := upgradeExecutable(exePath, f.srv.Client(), f.srv.URL, "v0.1.0", false, &out)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch — refusing") {
		t.Fatalf("err = %v, want the checksum mismatch refusal", err)
	}

	got, rerr := os.ReadFile(exePath)
	if rerr != nil {
		t.Fatalf("read copy: %v", rerr)
	}
	if !bytes.Equal(got, []byte("old release bytes")) {
		t.Fatalf("copy = %q, want the old bytes intact", got)
	}
	wantNoUpgradeLeftovers(t, exePath)
	if strings.Contains(out.String(), "upgraded") {
		t.Errorf("stdout %q, want no upgrade claim on a refused download", out.String())
	}
}

func TestUpgradeSameVersionIsNoOp(t *testing.T) {
	f := releaseFixture(t, "v0.1.0", []byte("same version bytes"))
	exePath := writeDummyExecutable(t, []byte("old release bytes"))

	var out bytes.Buffer
	if err := upgradeExecutable(exePath, f.srv.Client(), f.srv.URL, "v0.1.0", false, &out); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if !strings.Contains(out.String(), "already at the latest release (v0.1.0)") {
		t.Errorf("stdout %q, want the already-latest line", out.String())
	}
	if n := f.downloads.Load(); n != 0 {
		t.Errorf("asset downloads = %d, want 0 (nothing to download)", n)
	}
	got, err := os.ReadFile(exePath)
	if err != nil || !bytes.Equal(got, []byte("old release bytes")) {
		t.Errorf("copy = %q (%v), want it untouched", got, err)
	}
}

func TestUpgradeRemoteOlderIsNoOp(t *testing.T) {
	f := releaseFixture(t, "v0.0.9", []byte("older release bytes"))
	exePath := writeDummyExecutable(t, []byte("old release bytes"))

	var out bytes.Buffer
	if err := upgradeExecutable(exePath, f.srv.Client(), f.srv.URL, "v0.1.0", false, &out); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if !strings.Contains(out.String(), "already at the latest release (v0.1.0)") {
		t.Errorf("stdout %q, want the already-latest line naming the running version", out.String())
	}
	if n := f.downloads.Load(); n != 0 {
		t.Errorf("asset downloads = %d, want 0", n)
	}
}

func TestUpgradeDryRunDownloadsNothing(t *testing.T) {
	newBin := []byte("new release bytes")
	f := releaseFixture(t, "v0.9.9", newBin)
	exePath := writeDummyExecutable(t, []byte("old release bytes"))

	var out bytes.Buffer
	if err := upgradeExecutable(exePath, f.srv.Client(), f.srv.URL, "v0.1.0", true, &out); err != nil {
		t.Fatalf("upgrade --dry-run: %v", err)
	}
	for _, want := range []string{
		"dry-run: would upgrade v0.1.0 → v0.9.9",
		"asset " + upgradeAssetName("v0.9.9"),
		"target " + exePath,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout %q, want it to contain %q", out.String(), want)
		}
	}
	if n := f.downloads.Load(); n != 0 {
		t.Errorf("asset downloads = %d, want 0 (a dry run never downloads)", n)
	}
	got, err := os.ReadFile(exePath)
	if err != nil || !bytes.Equal(got, []byte("old release bytes")) {
		t.Errorf("copy = %q (%v), want it untouched by the dry run", got, err)
	}
	wantNoUpgradeLeftovers(t, exePath)
}

func TestUpgradeServerErrorFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	exePath := writeDummyExecutable(t, []byte("old release bytes"))

	var out bytes.Buffer
	err := upgradeExecutable(exePath, srv.Client(), srv.URL, "v0.1.0", false, &out)
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("err = %v, want the server failure surfaced", err)
	}
	got, rerr := os.ReadFile(exePath)
	if rerr != nil || !bytes.Equal(got, []byte("old release bytes")) {
		t.Errorf("copy = %q (%v), want the old bytes intact", got, rerr)
	}
}

func TestUpgradeDevBuildRefusesWithoutContactingGitHub(t *testing.T) {
	f := releaseFixture(t, "v0.9.9", []byte("new release bytes"))
	exePath := writeDummyExecutable(t, []byte("old release bytes"))

	var out bytes.Buffer
	err := upgradeExecutable(exePath, f.srv.Client(), f.srv.URL, "dev", false, &out)
	if err == nil {
		t.Fatal("a dev build must refuse to self-update")
	}
	if !strings.Contains(err.Error(), "go install") || !strings.Contains(err.Error(), upgradeReleasesURL) {
		t.Fatalf("err = %v, want the refusal pointing at go install and the releases page", err)
	}
	if n := f.downloads.Load(); n != 0 {
		t.Errorf("asset downloads = %d, want 0 (nothing is fetched for a dev build)", n)
	}
	got, rerr := os.ReadFile(exePath)
	if rerr != nil || !bytes.Equal(got, []byte("old release bytes")) {
		t.Errorf("copy = %q (%v), want it untouched", got, rerr)
	}
}

func TestUpgradeMissingChecksumLineRefuses(t *testing.T) {
	f := newUpgradeFixture(t, "v0.9.9", map[string][]byte{
		upgradeAssetName("v0.9.9"): []byte("new release bytes"),
		upgradeChecksums:           []byte("0000000000000000000000000000000000000000000000000000000000000000  some-other-file\n"),
	})
	exePath := writeDummyExecutable(t, []byte("old release bytes"))

	var out bytes.Buffer
	err := upgradeExecutable(exePath, f.srv.Client(), f.srv.URL, "v0.1.0", false, &out)
	if err == nil || !strings.Contains(err.Error(), "no checksum for") {
		t.Fatalf("err = %v, want the unverifiable-binary refusal", err)
	}
	got, rerr := os.ReadFile(exePath)
	if rerr != nil || !bytes.Equal(got, []byte("old release bytes")) {
		t.Errorf("copy = %q (%v), want the old bytes intact", got, rerr)
	}
	wantNoUpgradeLeftovers(t, exePath)
}

func TestUpgradeSendsTokenNeverLogsIt(t *testing.T) {
	const token = "ghp-upgrade-secret-token-value"
	t.Setenv("GITHUB_TOKEN", token)
	newBin := []byte("new release bytes")
	f := releaseFixture(t, "v0.9.9", newBin)
	exePath := writeDummyExecutable(t, []byte("old release bytes"))

	var out bytes.Buffer
	if err := upgradeExecutable(exePath, f.srv.Client(), f.srv.URL, "v0.1.0", false, &out); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	f.mu.Lock()
	auth := f.authHeader
	f.mu.Unlock()
	if auth != "Bearer "+token {
		t.Fatalf("authorization = %q, want the token on the metadata request", auth)
	}
	// I11: the token must never surface in the output.
	if strings.Contains(out.String(), token) {
		t.Errorf("stdout leaks the token: %s", out.String())
	}
}

func TestParseSemver(t *testing.T) {
	tests := []struct {
		in   string
		want [3]int
		ok   bool
	}{
		{"v0.3.1", [3]int{0, 3, 1}, true},
		{"0.3.1", [3]int{0, 3, 1}, true},
		{"v10.20.30", [3]int{10, 20, 30}, true},
		{"v0.4", [3]int{}, false},
		{"v0.4.0.1", [3]int{}, false},
		{"v0.4.0-5-g1ab2c3d", [3]int{}, false},
		{"dev", [3]int{}, false},
		{"none", [3]int{}, false},
		{"vx.y.z", [3]int{}, false},
		{"", [3]int{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, ok := parseSemver(tt.in)
			if ok != tt.ok || got != tt.want {
				t.Errorf("parseSemver(%q) = %v, %v, want %v, %v", tt.in, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestCompareSemver(t *testing.T) {
	tests := []struct {
		a, b [3]int
		want int
	}{
		{[3]int{0, 3, 1}, [3]int{0, 3, 1}, 0},
		{[3]int{0, 4, 0}, [3]int{0, 3, 1}, 1},
		{[3]int{0, 3, 9}, [3]int{0, 4, 0}, -1},
		{[3]int{1, 0, 0}, [3]int{0, 99, 99}, 1},
		{[3]int{0, 99, 99}, [3]int{1, 0, 0}, -1},
	}
	for _, tt := range tests {
		name := fmt.Sprintf("%v-vs-%v", tt.a, tt.b)
		t.Run(name, func(t *testing.T) {
			if got := compareSemver(tt.a, tt.b); got != tt.want {
				t.Errorf("compareSemver(%v, %v) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestUpgradeAssetName(t *testing.T) {
	tests := []struct {
		goos, goarch, want string
	}{
		{"linux", "amd64", "mirage-v0.4.0-linux-amd64"},
		{"linux", "arm64", "mirage-v0.4.0-linux-arm64"},
		{"darwin", "amd64", "mirage-v0.4.0-darwin-amd64"},
		{"darwin", "arm64", "mirage-v0.4.0-darwin-arm64"},
		{"windows", "amd64", "mirage-v0.4.0-windows-amd64.exe"},
		{"windows", "arm64", "mirage-v0.4.0-windows-arm64.exe"},
		{"freebsd", "amd64", ""},
		{"linux", "386", ""},
	}
	for _, tt := range tests {
		t.Run(tt.goos+"/"+tt.goarch, func(t *testing.T) {
			// The name is computed from the runtime; pin the runtime pair
			// by replicating the rule under test conditions.
			got := assetNameFor(tt.goos, tt.goarch, "v0.4.0")
			if got != tt.want {
				t.Errorf("asset name = %q, want %q", got, tt.want)
			}
		})
	}
	// The running platform is one of the supported pairs — the good-path
	// tests depend on a name existing here.
	if assetNameFor(runtime.GOOS, runtime.GOARCH, "v0.4.0") == "" {
		t.Fatalf("no release asset for this platform (%s/%s); the good-path tests need one", runtime.GOOS, runtime.GOARCH)
	}
}

func TestUpgradeCommandRefusesDevBuild(t *testing.T) {
	// Under `go test` the version var holds its dev default, which is
	// exactly the refusal this test wants.
	runCmd := capture(t)
	code, out, errOut := runCmd("upgrade")
	if code != exitFail {
		t.Fatalf("exit code = %d, want %d", code, exitFail)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty (the refusal is an error, and errors go to stderr)", out)
	}
	if !strings.Contains(errOut, "mirage upgrade:") {
		t.Errorf("stderr %q, want the command prefix", errOut)
	}
	if !strings.Contains(errOut, "go install") || !strings.Contains(errOut, upgradeReleasesURL) {
		t.Errorf("stderr %q, want the refusal pointing at go install and the releases page", errOut)
	}
}

func TestUpgradeCommandDryRunViaEnvBase(t *testing.T) {
	// MIRAGE_UPGRADE_BASE redirects the whole command at the fixture; the
	// version var is pinned to a release shape for this test (the same
	// swap-and-restore discipline as the stdout/stderr capture; `go test`
	// otherwise leaves the ldflags default in place).
	f := releaseFixture(t, "v0.9.9", []byte("new release bytes"))
	t.Setenv("MIRAGE_UPGRADE_BASE", f.srv.URL)
	old := version
	version = "v0.1.0"
	t.Cleanup(func() { version = old })

	runCmd := capture(t)
	code, out, errOut := runCmd("upgrade", "--dry-run")
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitOK, errOut)
	}
	for _, want := range []string{
		"dry-run: would upgrade v0.1.0 → v0.9.9",
		"asset " + upgradeAssetName("v0.9.9"),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q, want it to contain %q", out, want)
		}
	}
	if n := f.downloads.Load(); n != 0 {
		t.Errorf("asset downloads = %d, want 0 (a dry run never downloads)", n)
	}
}

func TestUpgradeCommandUsage(t *testing.T) {
	runCmd := capture(t)

	t.Run("help prints the usage", func(t *testing.T) {
		code, out, errOut := runCmd("upgrade", "-h")
		if code != exitOK {
			t.Errorf("exit code = %d, want %d", code, exitOK)
		}
		if !strings.Contains(out, "usage: mirage upgrade [--dry-run]") {
			t.Errorf("stdout %q, want the usage line", out)
		}
		if errOut != "" {
			t.Errorf("stderr = %q, want empty", errOut)
		}
	})

	t.Run("unknown flag is a usage error", func(t *testing.T) {
		code, _, _ := runCmd("upgrade", "--bogus")
		if code != exitUsage {
			t.Errorf("exit code = %d, want %d", code, exitUsage)
		}
	})

	t.Run("positional argument is a usage error", func(t *testing.T) {
		code, _, _ := runCmd("upgrade", "now")
		if code != exitUsage {
			t.Errorf("exit code = %d, want %d", code, exitUsage)
		}
	})
}
