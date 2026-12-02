package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/namandhakad712/Mirage/internal/config"
	"github.com/namandhakad712/Mirage/internal/wizard"
)

// wizardChecks is doctor's view of the setup wizard: the state file
// explains what setup did (and how to undo it), and the LOOK lock's
// countdown is reported as a promise kept, not an error. The lock
// refusal itself is Validate's job; doctor explains.
func TestWizardChecks(t *testing.T) {
	t.Run("no state file is fine", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "mirage.yaml")
		if err := os.WriteFile(path, []byte("dashboard_token: t\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		checks := wizardChecks(path, cfg)
		if len(checks) != 1 || checks[0].Name != "wizard state" || !checks[0].OK {
			t.Fatalf("checks = %+v, want one passing wizard-state check", checks)
		}
		if !strings.Contains(checks[0].Detail, "no wizard state") {
			t.Errorf("detail %q, want the hand-written-setup explanation", checks[0].Detail)
		}
	})

	t.Run("lock countdown reads as a promise", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "mirage.yaml")
		future := time.Now().AddDate(0, 0, 6).UTC().Format(time.RFC3339)
		yaml := "dashboard_token: t\nenforcement:\n  armed_after: \"" + future + "\"\n"
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		var lock *check
		checks := wizardChecks(path, cfg)
		for i := range checks {
			if checks[i].Name == "enforce lock" {
				lock = &checks[i]
			}
		}
		if lock == nil || !lock.OK {
			t.Fatalf("want a passing enforce-lock check, got %+v", lock)
		}
		if !strings.Contains(lock.Detail, "unlocks in") {
			t.Errorf("detail %q, want the countdown", lock.Detail)
		}
	})

	t.Run("unlocked lock says so", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "mirage.yaml")
		past := time.Now().AddDate(0, 0, -8).UTC().Format(time.RFC3339)
		yaml := "dashboard_token: t\nenforcement:\n  armed_after: \"" + past + "\"\n"
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range wizardChecks(path, cfg) {
			if c.Name == "enforce lock" {
				if !strings.Contains(c.Detail, "unlocked since") {
					t.Errorf("detail %q, want the released message", c.Detail)
				}
				return
			}
		}
		t.Fatal("no enforce-lock check for a present armed_after")
	})

	t.Run("wizard state reports stack and ledger", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "mirage.yaml")
		var out strings.Builder
		_, err := wizard.Run(wizard.Options{
			ConfigPath: path,
			Stack:      "nginx",
			In:         strings.NewReader(""),
			Out:        &out,
		})
		if err != nil {
			t.Fatalf("wizard run: %v", err)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range wizardChecks(path, cfg) {
			if c.Name == "wizard state" {
				if !c.OK || !strings.Contains(c.Detail, "stack nginx") || !strings.Contains(c.Detail, "mirage init --undo") {
					t.Errorf("detail %q, want the stack and the undo hint", c.Detail)
				}
				return
			}
		}
		t.Fatal("no wizard-state check after a wizard setup")
	})

	t.Run("malformed lock date is a failing check", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "mirage.yaml")
		if err := os.WriteFile(path, []byte("dashboard_token: t\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// The loader would refuse this file at boot; doctor's check is
		// fed the parsed shape directly so the explanation is testable.
		cfg := config.Default()
		cfg.DashboardToken = "t"
		cfg.Enforcement.ArmedAfter = "soonish"
		for _, c := range wizardChecks(path, cfg) {
			if c.Name == "enforce lock" {
				if c.OK || !strings.Contains(c.Detail, "not an RFC3339 date") {
					t.Errorf("check %+v, want the malformed-date failure", c)
				}
				return
			}
		}
		t.Fatal("no enforce-lock check for a malformed date")
	})
}
