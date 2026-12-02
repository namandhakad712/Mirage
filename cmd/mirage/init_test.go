package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/namandhakad712/Mirage/internal/model"
)

// tokenPattern matches the generated dashboard token line of the starter
// config: 64 lowercase hex characters, the crypto/rand shape.
var tokenPattern = regexp.MustCompile(`dashboard_token: "([0-9a-f]{64})"`)

func TestVersionPrintsBuildAndSpecVersions(t *testing.T) {
	runCmd := capture(t)
	code, out, errOut := runCmd("version")
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitOK, errOut)
	}
	if !strings.Contains(out, "mirage "+version) {
		t.Errorf("output %q, want the version line naming %q", out, version)
	}
	// The spec version is the handshake every decision carries; reporting
	// anything else here would be a lie about the wire contract.
	if !strings.Contains(out, "spec "+model.SpecVersion) {
		t.Errorf("output %q, want spec %s", out, model.SpecVersion)
	}
	if !strings.Contains(out, "protocol "+model.ProtocolVersion) {
		t.Errorf("output %q, want protocol %s", out, model.ProtocolVersion)
	}
	if !strings.Contains(out, "commit "+commit) {
		t.Errorf("output %q, want the commit line naming %q", out, commit)
	}
}

func TestVersionRejectsArgumentsAndFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"unexpected argument", []string{"version", "extra"}, exitUsage},
		{"unknown flag", []string{"version", "--bogus"}, exitUsage},
		{"help flag", []string{"version", "-h"}, exitOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runCmd := capture(t)
			code, _, _ := runCmd(tc.args...)
			if code != tc.want {
				t.Errorf("exit code = %d, want %d", code, tc.want)
			}
		})
	}
}

func TestInitWizardWritesValidConfig(t *testing.T) {
	runCmd := capture(t)
	path := filepath.Join(t.TempDir(), "mirage.yaml")
	code, out, errOut := runCmd("init", "--config", path, "--stack", "nginx")
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, exitOK, errOut)
	}
	if !strings.Contains(out, "setup complete (stack: nginx") {
		t.Errorf("stdout %q, want the completion line naming the stack", out)
	}
	// The wizard's three beginner guarantees, in its own words.
	for _, want := range []string{
		"You are in LOOK (Watch) mode. Mirage is watching. Nothing is blocked yet.",
		"engine wiring: PASS",
		"mirage init --undo",
		"mirage doctor --config " + path,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q — the wizard's contract with a beginner", want)
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	// The init contract is a config that PASSES validation, not merely a
	// file that was written; load it exactly like every subcommand does.
	if _, err := loadConfig(path); err != nil {
		t.Fatalf("generated config does not load: %v", err)
	}
	m := tokenPattern.FindSubmatch(raw)
	if m == nil {
		t.Fatalf("generated config has no 64-hex dashboard token:\n%s", raw)
	}
	if !strings.Contains(string(raw), "armed_after") {
		t.Errorf("generated config lacks the LOOK lock (enforcement.armed_after)")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat generated config: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("generated config mode = %04o, want 0600 (it carries the one inline secret)", perm)
	}
	// The wizard's bookkeeping lives next to the config: state + undo
	// ledger, and the stack's generated snippet.
	for _, p := range []string{
		filepath.Join(filepath.Dir(path), "mirage-wizard.json"),
		filepath.Join(filepath.Dir(path), "mirage-generated", "nginx-mirage.conf"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("wizard did not write %s: %v", p, err)
		}
	}
}

func TestInitRejectsUnknownStack(t *testing.T) {
	runCmd := capture(t)
	path := filepath.Join(t.TempDir(), "mirage.yaml")
	code, _, errOut := runCmd("init", "--config", path, "--stack", "holodeck")
	if code != exitFail {
		t.Errorf("exit code = %d, want %d", code, exitFail)
	}
	if !strings.Contains(errOut, "unknown stack") {
		t.Errorf("stderr %q, want the unknown-stack refusal listing real stacks", errOut)
	}
}

func TestInitUndoFlagRestoresLastChange(t *testing.T) {
	runCmd := capture(t)
	path := filepath.Join(t.TempDir(), "mirage.yaml")
	if code, _, errOut := runCmd("init", "--config", path, "--stack", "nginx"); code != exitOK {
		t.Fatalf("init exit code = %d; stderr: %s", code, errOut)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Undo the last wizard change (the LOOK-lock rewrite): the config
	// loses its armed_after block and stays loadable.
	code, out, errOut := runCmd("init", "--config", path, "--undo")
	if code != exitOK {
		t.Fatalf("undo exit code = %d, want %d; stderr: %s", code, exitFail, errOut)
	}
	if !strings.Contains(out, "mirage init --undo: restored") {
		t.Errorf("stdout %q, want the restore report", out)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) == string(after) {
		t.Error("undo changed nothing")
	}
	if strings.Contains(string(after), "armed_after") {
		t.Error("undo of the lock step left the lock in place")
	}
	if _, err := loadConfig(path); err != nil {
		t.Fatalf("config after undo does not load: %v", err)
	}
}

func TestInitRefusesOverwrite(t *testing.T) {
	runCmd := capture(t)
	path := filepath.Join(t.TempDir(), "mirage.yaml")
	if code, _, _ := runCmd("init", "--config", path, "--stack", "nginx"); code != exitOK {
		t.Fatalf("first init exit code = %d, want %d", code, exitOK)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}

	code, out, errOut := runCmd("init", "--config", path)
	if code != exitFail {
		t.Errorf("second init exit code = %d, want %d", code, exitFail)
	}
	if !strings.Contains(errOut, "already exists") {
		t.Errorf("stderr %q, want the already-exists refusal", errOut)
	}
	if !strings.Contains(errOut, "--force") {
		t.Errorf("stderr %q, want --force mentioned", errOut)
	}
	if out != "" {
		t.Errorf("stdout %q, want empty on refusal", out)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("re-read config: %v", err)
	}
	if string(before) != string(after) {
		t.Error("refused init modified the existing file")
	}
}

func TestInitForceOverwritesWithFreshToken(t *testing.T) {
	runCmd := capture(t)
	path := filepath.Join(t.TempDir(), "mirage.yaml")
	if code, _, _ := runCmd("init", "--config", path, "--stack", "nginx"); code != exitOK {
		t.Fatalf("first init exit code = %d, want %d", code, exitOK)
	}
	first := readToken(t, path)

	code, _, errOut := runCmd("init", "--config", path, "--stack", "nginx", "--force")
	if code != exitOK {
		t.Fatalf("forced init exit code = %d, want %d; stderr: %s", code, exitOK, errOut)
	}
	second := readToken(t, path)
	if first == second {
		// The token must be freshly generated: a repeated token would mean
		// init is minting predictable secrets, the exact opposite of its
		// job (the collision chance for two honest 32-byte draws is
		// negligible; equality here is a bug, not bad luck).
		t.Fatalf("forced init regenerated the same token %q", first)
	}
}

// readToken extracts the dashboard token from a generated config.
func readToken(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	m := tokenPattern.FindSubmatch(raw)
	if m == nil {
		t.Fatalf("no 64-hex dashboard token in %s:\n%s", path, raw)
	}
	return string(m[1])
}
