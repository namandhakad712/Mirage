package wizard

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// change tracks one file the wizard is about to write, so the write is
// backup-first and undoable. diff is a plain line summary shown BEFORE
// the write when the file exists — the operator sees what changes, not
// just that something changed.
type change struct {
	path    string
	content []byte
	note    string
	// existed records whether the file was there before, for the
	// "created" flag in the ledger entry.
	existed bool
}

// planChange builds a change for writing content to path.
func planChange(path string, content []byte, note string) (*change, error) {
	c := &change{path: path, content: content, note: note}
	if _, err := os.Stat(path); err == nil {
		c.existed = true
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	return c, nil
}

// diffSummary renders the old->new line delta, capped: enough to see the
// shape of the change, not a wall. Only the changed lines are printed —
// a config that turns one key is a one-line diff, and showing 40
// unchanged lines around it is noise.
func (c *change) diffSummary(out io.Writer) {
	if !c.existed {
		fmt.Fprintf(out, "  new file: %s (%d bytes)\n", c.path, len(c.content))
		return
	}
	old, err := os.ReadFile(c.path)
	if err != nil {
		fmt.Fprintf(out, "  replacing %s (cannot read it for a diff: %v)\n", c.path, err)
		return
	}
	oldLines := strings.Split(string(old), "\n")
	newLines := strings.Split(string(c.content), "\n")
	removed, added := lineDiff(oldLines, newLines)
	if removed == 0 && added == 0 {
		fmt.Fprintf(out, "  %s: no line changes (comment or whitespace only)\n", c.path)
		return
	}
	fmt.Fprintf(out, "  %s: %d line(s) removed, %d added:\n", c.path, removed, added)
	for _, l := range removedLines(oldLines, newLines, 5) {
		fmt.Fprintf(out, "    - %s\n", l)
	}
	for _, l := range addedLines(oldLines, newLines, 5) {
		fmt.Fprintf(out, "    + %s\n", l)
	}
}

// lineDiff counts removed/added lines between two line slices (set
// semantics per side; good enough for a summary of hand-written config
// files, where ordering changes are rare and shown by the lists below).
func lineDiff(old, new []string) (removed, added int) {
	counts := map[string]int{}
	for _, l := range old {
		counts[strings.TrimSpace(l)]++
	}
	for _, l := range new {
		counts[strings.TrimSpace(l)]--
	}
	for _, n := range counts {
		if n > 0 {
			removed += n
		} else if n < 0 {
			added += -n
		}
	}
	return removed, added
}

// removedLines/addedLines return up to cap representative removed/added
// lines for the diff display.
func removedLines(old, new []string, cap int) []string {
	return diffSide(old, new, "- ", cap)
}

func addedLines(old, new []string, cap int) []string {
	return diffSide(new, old, "+ ", cap)
}

func diffSide(a, b []string, _ string, cap int) []string {
	have := map[string]int{}
	for _, l := range b {
		have[strings.TrimSpace(l)]++
	}
	var out []string
	for _, l := range a {
		key := strings.TrimSpace(l)
		if key == "" {
			continue
		}
		if have[key] > 0 {
			have[key]--
			continue
		}
		out = append(out, l)
		if len(out) >= cap {
			break
		}
	}
	return out
}

// apply performs the change: backup of the existing file, write of the
// new content, and a ledger entry appended to the state. The backup is
// numbered by the ledger sequence so multiple changes to one file cannot
// overwrite each other's history.
func (c *change) apply(st *State, configPath string, out io.Writer, now time.Time) error {
	backup := ""
	if c.existed {
		dir := BackupsDir(configPath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
		backup = filepath.Join(dir, fmt.Sprintf("%03d-%s", st.nextSeq(), filepath.Base(c.path)))
		old, err := os.ReadFile(c.path)
		if err != nil {
			return fmt.Errorf("read %s for backup: %w", c.path, err)
		}
		if err := os.WriteFile(backup, old, 0o600); err != nil {
			return fmt.Errorf("write backup %s: %w", backup, err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
		return fmt.Errorf("create dir for %s: %w", c.path, err)
	}
	if err := os.WriteFile(c.path, c.content, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", c.path, err)
	}
	st.Ledger = append(st.Ledger, LedgerEntry{
		Seq:     st.nextSeq(),
		Path:    c.path,
		Backup:  backup,
		Created: !c.existed,
		At:      now,
		Note:    c.note,
	})
	if backup != "" {
		fmt.Fprintf(out, "  backup: %s\n", backup)
	}
	return nil
}

// undoLast restores the most recent ledger entry: a backup is copied
// back, a wizard-created file is removed. The entry is popped from the
// ledger either way, and the remaining count is reported so the operator
// knows how much history is left.
func undoLast(configPath string, out io.Writer) error {
	st, err := LoadState(configPath)
	if err != nil {
		return err
	}
	if len(st.Ledger) == 0 {
		return fmt.Errorf("no wizard changes to undo (ledger is empty)")
	}
	e := st.Ledger[len(st.Ledger)-1]
	st.Ledger = st.Ledger[:len(st.Ledger)-1]

	switch {
	case e.Backup != "":
		raw, err := os.ReadFile(e.Backup)
		if err != nil {
			return fmt.Errorf("read backup %s: %w", e.Backup, err)
		}
		if err := os.WriteFile(e.Path, raw, 0o600); err != nil {
			return fmt.Errorf("restore %s: %w", e.Path, err)
		}
		fmt.Fprintf(out, "mirage init --undo: restored %s from %s\n", e.Path, e.Backup)
	case e.Created:
		if err := os.Remove(e.Path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", e.Path, err)
		}
		fmt.Fprintf(out, "mirage init --undo: removed %s (it was created by the wizard)\n", e.Path)
	default:
		// A ledger entry with neither a backup nor Created is a bug in
		// the ledger, not a state to guess around.
		return fmt.Errorf("ledger entry %d for %s has no backup and was not created by the wizard", e.Seq, e.Path)
	}
	fmt.Fprintf(out, "  change was: %s\n", e.Note)
	fmt.Fprintf(out, "  %d wizard change(s) left in the ledger\n", len(st.Ledger))
	if err := st.Save(configPath); err != nil {
		return fmt.Errorf("save state: %w", err)
	}
	return nil
}
