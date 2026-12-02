// Package wizard is the guided setup behind `mirage init`: it asks where
// the site lives, walks the matching integration path one step at a time,
// proves each step with a live "Test it" check, and never changes a file
// without a backup, a diff and an undo entry.
//
// The wizard runs at SETUP time, not request time: it may make network
// calls (a DNS lookup, one request to the operator's own site) because it
// is not in the request path — the hot path's no-network rule (I3) is
// about `mirage serve` deciding requests, and a wizard that cannot look
// anything up cannot promise a working setup.
//
// Everything the wizard writes lands next to the configuration file:
//
//	mirage.yaml            the site configuration (written by the wizard)
//	mirage-wizard.json     state + the change ledger (see State)
//	mirage-backups/        one file per change, numbered
//	mirage-generated/      copy-paste snippets for the operator's stack
//
// All of it is plain files; `mirage init --undo` walks the ledger
// backwards one entry at a time, and removing the directory removes
// Mirage.
package wizard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// stateVersion is the on-disk format of the wizard state. A state file
// with a different version is refused, not guessed at.
const stateVersion = 1

// State is everything the wizard remembers between runs: the stack the
// operator chose, when LOOK mode started (the 7-day enforcement lock is
// computed from the configuration's armed_after field, and mirrored here
// for reporting), which steps completed, and the ledger of file changes
// that --undo walks backwards.
type State struct {
	Version       int           `json:"version"`
	Stack         string        `json:"stack"`
	Domain        string        `json:"domain,omitempty"`
	LookStartedAt time.Time     `json:"look_started_at"`
	Steps         []string      `json:"completed_steps"`
	Ledger        []LedgerEntry `json:"ledger"`
}

// LedgerEntry is one wizard-made file change: the file, the backup taken
// before overwriting (empty when the wizard created the file — undo then
// removes it), and a human note explaining what the change was.
type LedgerEntry struct {
	Seq     int       `json:"seq"`
	Path    string    `json:"path"`
	Backup  string    `json:"backup,omitempty"`
	Created bool      `json:"created"`
	At      time.Time `json:"at"`
	Note    string    `json:"note"`
}

// statePath is the state file for a given configuration path: same
// directory, fixed name, so the state never orphans the config.
func statePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "mirage-wizard.json")
}

// BackupsDir is the directory backups are written to (next to the config).
func BackupsDir(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "mirage-backups")
}

// GeneratedDir is where stack snippets are written (next to the config).
func GeneratedDir(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "mirage-generated")
}

// LoadState reads the wizard state for a configuration path. A missing
// file returns a zero State and no error: a fresh setup has no state, and
// that is not a failure. A present but unreadable or wrong-version file
// IS an error — a state the wizard cannot understand must not be quietly
// reset, because the ledger would be lost.
func LoadState(configPath string) (*State, error) {
	raw, err := os.ReadFile(statePath(configPath))
	if errors.Is(err, os.ErrNotExist) {
		return &State{Version: stateVersion}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", statePath(configPath), err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse %s: %w", statePath(configPath), err)
	}
	if st.Version != stateVersion {
		return nil, fmt.Errorf("%s: state version %d, want %d (written by a different Mirage; remove the file only if you accept losing the undo ledger)",
			statePath(configPath), st.Version, stateVersion)
	}
	return &st, nil
}

// Save writes the state atomically: a temp file in the same directory,
// then rename, so an interrupted save leaves either the old or the new
// state, never a truncated one.
func (st *State) Save(configPath string) error {
	st.Version = stateVersion
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	p := statePath(configPath)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, p); err != nil {
		return fmt.Errorf("rename %s: %w", p, err)
	}
	return nil
}

// recordStep marks a step completed if it is not already (re-runs of the
// wizard must not duplicate entries).
func (st *State) recordStep(id string) {
	for _, s := range st.Steps {
		if s == id {
			return
		}
	}
	st.Steps = append(st.Steps, id)
}

// nextSeq is the next ledger sequence number (1-based, monotonic).
func (st *State) nextSeq() int {
	if len(st.Ledger) == 0 {
		return 1
	}
	return st.Ledger[len(st.Ledger)-1].Seq + 1
}
