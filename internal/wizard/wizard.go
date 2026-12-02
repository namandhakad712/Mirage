package wizard

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/namandhakad712/Mirage/internal/config"
)

// lookLockDays is how long a fresh setup stays in LOOK mode before
// enforcement can be switched on: one week of watching first. The lock
// is a product rail (I9's spirit — enforcement is earned, not day-one),
// not a security boundary: it lives in the configuration file and fails
// closed at boot, and an operator who edits the file by hand is
// overriding a promise to themselves, not a protection.
const lookLockDays = 7

// Options is everything the wizard needs. In and Out are required (the
// CLI passes stdin/stdout; tests pass pipes). The remaining fields are
// injection points so tests can drive network-touching checks without
// a network.
type Options struct {
	ConfigPath string
	Stack      string // "" = ask
	Domain     string // "" = ask when a stack needs it
	Force      bool
	In         io.Reader
	Out        io.Writer
	NSLookup   func(domain string) ([]string, error)
	HTTPGet    func(url string) (*HTTPResp, error)
	Now        func() time.Time
}

// Result is the wizard's report: what was chosen, when enforcement
// unlocks, every test-it outcome, and the ledger of file changes.
type Result struct {
	Stack      string
	Domain     string
	LookUnlock time.Time
	Tests      []TestResult
	Ledger     []LedgerEntry
}

// runCtx is the state one wizard run carries between steps.
type runCtx struct {
	opts         Options
	st           *State
	out          io.Writer
	now          time.Time
	token        string
	loadedConfig *config.Config
	results      []TestResult
}

// Run drives the whole wizard. It returns an error only for hard
// failures (a file could not be written, the state is unreadable); a
// failed or skipped Test-it is a Result entry, never a run error —
// a setup that reported its failed check is a successful wizard.
func Run(opts Options) (*Result, error) {
	if opts.ConfigPath == "" {
		opts.ConfigPath = "mirage.yaml"
	}
	if opts.In == nil || opts.Out == nil {
		return nil, errors.New("wizard: input and output are required")
	}
	if opts.NSLookup == nil {
		opts.NSLookup = realNSLookup
	}
	if opts.HTTPGet == nil {
		opts.HTTPGet = realHTTPGet
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	if _, err := os.Stat(opts.ConfigPath); err == nil && !opts.Force {
		return nil, fmt.Errorf("%s already exists (use --force to run the wizard over it)", opts.ConfigPath)
	}
	st, err := LoadState(opts.ConfigPath)
	if err != nil {
		return nil, err
	}

	rc := &runCtx{opts: opts, st: st, out: opts.Out, now: opts.Now()}

	// The one question the whole flow hangs on.
	stack, err := rc.askStack()
	if err != nil {
		return nil, err
	}
	rc.st.Stack = stack.ID
	fmt.Fprintf(rc.out, "Setting up for: %s\n", stack.Label)

	// The stack's own checklist (includes writing the configuration).
	if err := runStack(rc, stack); err != nil {
		return nil, err
	}

	// Step 3, the same for every stack: LOOK mode and its lock.
	if err := rc.lookLock(); err != nil {
		return nil, err
	}

	if err := rc.st.Save(opts.ConfigPath); err != nil {
		return nil, err
	}

	fmt.Fprintf(rc.out, "\nDone. What just happened:\n")
	for _, res := range rc.results {
		printResult(rc.out, res)
	}
	fmt.Fprintf(rc.out, "\nEvery change the wizard made is listed in %s and reversible:\n", statePath(opts.ConfigPath))
	fmt.Fprintf(rc.out, "    mirage init --undo        (restores the last change, one at a time)\n")
	fmt.Fprintf(rc.out, "And the honest health check, any time:\n")
	fmt.Fprintf(rc.out, "    mirage doctor --config %s\n", opts.ConfigPath)

	return &Result{
		Stack:      stack.ID,
		Domain:     rc.st.Domain,
		LookUnlock: rc.st.LookStartedAt.Add(lookLockDays * 24 * time.Hour),
		Tests:      rc.results,
		Ledger:     rc.st.Ledger,
	}, nil
}

// Undo removes the last wizard-made change (see undoLast).
func Undo(configPath string, out io.Writer) error {
	if configPath == "" {
		configPath = "mirage.yaml"
	}
	return undoLast(configPath, out)
}

// askStack asks the one question and reads the answer: a number from
// the menu or the stack's name. Three bad answers end the wizard —
// guessing a stack would set up the wrong integration silently.
func (rc *runCtx) askStack() (stackChoice, error) {
	if rc.opts.Stack != "" {
		s, ok := stackByID(rc.opts.Stack)
		if !ok {
			return s, fmt.Errorf("unknown stack %q (choices: %s)", rc.opts.Stack, stackIDs())
		}
		return s, nil
	}
	fmt.Fprintf(rc.out, "Where does your site live?\n")
	for i, s := range stackMenu {
		fmt.Fprintf(rc.out, "  %d. %s\n", i+1, s.Label)
	}
	fmt.Fprintf(rc.out, "Choose 1-%d (or its name): ", len(stackMenu))
	for try := 0; try < 3; try++ {
		line, ok := rc.readLine()
		if !ok {
			return stackChoice{}, errors.New("no answer given — re-run and choose, or use --stack (see: mirage init -h)")
		}
		if s, ok := parseStackAnswer(line); ok {
			return s, nil
		}
		fmt.Fprintf(rc.out, "Not one of the choices — try again (1-%d or the name): ", len(stackMenu))
	}
	return stackChoice{}, errors.New("three unrecognized answers — stopping rather than guessing your setup")
}

// parseStackAnswer accepts both "3" and "nginx" (case-blind, and a
// leading label match for "nginx or my own server").
func parseStackAnswer(line string) (stackChoice, bool) {
	line = strings.TrimSpace(line)
	if n, err := strconv.Atoi(line); err == nil {
		if n >= 1 && n <= len(stackMenu) {
			return stackMenu[n-1], true
		}
		return stackChoice{}, false
	}
	for _, s := range stackMenu {
		if strings.EqualFold(s.ID, line) || strings.EqualFold(s.Label, line) {
			return s, true
		}
	}
	for _, s := range stackMenu {
		if strings.HasPrefix(strings.ToLower(s.Label), strings.ToLower(line)) && line != "" {
			return s, true
		}
	}
	return stackChoice{}, false
}

// stackIDs lists the stack ids for error messages.
func stackIDs() string {
	var ids []string
	for _, s := range stackMenu {
		ids = append(ids, s.ID)
	}
	return strings.Join(ids, ", ")
}

// domain returns the domain to check, asking once when a stack needs
// one and none was given. An empty answer is allowed: every check that
// needs a domain skips itself and says so.
func (rc *runCtx) domain() string {
	if rc.st.Domain != "" {
		return rc.st.Domain
	}
	if rc.opts.Domain != "" {
		rc.st.Domain = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(rc.opts.Domain, "https://"), "http://"))
		return rc.st.Domain
	}
	fmt.Fprintf(rc.out, "What is your site's address? (like example.com — leave empty to skip the live checks): ")
	line, _ := rc.readLine()
	rc.st.Domain = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(line), "https://"), "http://"))
	return rc.st.Domain
}

// lookupNS and httpGet resolve the injectables.
func (rc *runCtx) lookupNS(domain string) ([]string, error) { return rc.opts.NSLookup(domain) }
func (rc *runCtx) httpGet() func(string) (*HTTPResp, error) { return rc.opts.HTTPGet }

// readLine reads one trimmed line from the input.
func (rc *runCtx) readLine() (string, bool) {
	r := bufio.NewReader(rc.opts.In)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return "", false
	}
	return strings.TrimSpace(line), true
}

// addResult records a test-it outcome for the final summary.
func (rc *runCtx) addResult(res TestResult) { rc.results = append(rc.results, res) }

// writeFile performs one undoable, diff-shown file write.
func (rc *runCtx) writeFile(path string, content []byte, note string) error {
	c, err := planChange(path, content, note)
	if err != nil {
		return err
	}
	fmt.Fprintf(rc.out, "  About to change %s:\n", path)
	c.diffSummary(rc.out)
	return c.apply(rc.st, rc.opts.ConfigPath, rc.out, rc.now)
}

// writeStarter writes the initial configuration: LOOK mode, a fresh
// dashboard token, nothing else — every absent key keeps its documented
// default. The file is loaded back through the strict loader before the
// wizard continues: a starter that would not boot is a bug caught here.
func (rc *runCtx) writeStarter() error {
	fmt.Fprintf(rc.out, "\nStep 0 — your Mirage configuration\n")
	token, err := generateDashboardToken()
	if err != nil {
		return err
	}
	rc.token = token
	if err := rc.writeFile(rc.opts.ConfigPath, []byte(buildConfigYAML(token, time.Time{})),
		"starter configuration: LOOK mode, generated dashboard token"); err != nil {
		return err
	}
	cfg, err := config.Load(rc.opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("the wizard's own starter failed validation (this is a bug): %w", err)
	}
	rc.loadedConfig = cfg
	rc.st.recordStep("write-config")
	fmt.Fprintf(rc.out, "  Dashboard token: generated (64 characters, random). It is in %s.\n", rc.opts.ConfigPath)
	fmt.Fprintf(rc.out, "  Copy it somewhere safe now — it is the password for Mirage's console.\n")
	return nil
}

// lookLock is step 3 for every stack: it rewrites the configuration with
// the enforcement lock (armed_after = one week out), records the LOOK
// start, and prints the mode message in the exact words a beginner
// should read.
func (rc *runCtx) lookLock() error {
	fmt.Fprintf(rc.out, "\nLast step — what happens next\n")
	unlock := rc.now.Add(lookLockDays * 24 * time.Hour)
	fmt.Fprintf(rc.out, "You are in LOOK (Watch) mode. Mirage is watching. Nothing is blocked yet.\n")
	fmt.Fprintf(rc.out, `  For the next %d days Mirage only records what it sees — no decoys get in
  anyone's way on their own (decoy answering starts in TRIPWIRES mode), and
  nothing is ever blocked until you say so. After %s you may turn on
  PROTECT; Mirage will refuse to enforce before that date, on purpose:
  a week of quiet watching first, so you see what your normal traffic
  looks like before anything acts on it.
`, lookLockDays, unlock.Format("January 2, 2006"))
	fmt.Fprintf(rc.out, "  The countdown is visible any time: mirage doctor --config %s\n", rc.opts.ConfigPath)
	fmt.Fprintf(rc.out, "  To stop Mirage entirely: stop the mirage process (Ctrl-C or your service\n  manager). The enforcement switch also has a one-line kill switch in the\n  configuration (enforcement.kill_switch) that drops it to watch-only at\n  once, without a restart of your site.\n")

	if err := rc.writeFile(rc.opts.ConfigPath, []byte(buildConfigYAML(rc.token, unlock)),
		fmt.Sprintf("LOOK lock: enforcement.armed_after set to %s (7 days of watching before enforce)", unlock.UTC().Format(time.RFC3339))); err != nil {
		return err
	}
	cfg, err := config.Load(rc.opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("locked configuration failed validation (this is a bug): %w", err)
	}
	rc.loadedConfig = cfg
	rc.st.LookStartedAt = rc.now
	rc.st.recordStep("look-lock")
	return nil
}

// buildConfigYAML renders the wizard's configuration: the minimal
// starter (LOOK mode + dashboard token) plus, once the lock step runs,
// the enforcement.armed_after date. Comments say what each key does in
// plain words; an armedAfter zero time omits the block.
func buildConfigYAML(token string, armedAfter time.Time) string {
	var b strings.Builder
	b.WriteString(`# Mirage site configuration — written by "mirage init".
#
# Minimal and valid as-is: every absent key keeps its documented default
# (the full annotated surface lives in mirage.example.yaml). Loading is
# strict — a typo is a boot-time error, never a silently disabled control.

# Operating mode. "look" observes and records only: no decoys are served,
# nothing is enforced. The ladder: look -> tripwires (decoys answer) ->
# protect (enforcement becomes possible, still opt-in below).
mode: "look"

# Dashboard token: the password for Mirage's console. Treat it like one.
dashboard_token: "`)
	b.WriteString(token)
	b.WriteString("\"\n")
	if !armedAfter.IsZero() {
		b.WriteString("\n# Enforcement lock, set by the setup wizard: one week of LOOK mode first.\n")
		b.WriteString("# Mirage refuses to start with enforcement enabled before this date.\n")
		b.WriteString("# Delete this line only if you accept skipping the quiet week.\n")
		b.WriteString("enforcement:\n  armed_after: \"")
		b.WriteString(armedAfter.UTC().Format(time.RFC3339))
		b.WriteString("\"\n")
	}
	return b.String()
}

// generateDashboardToken: 32 bytes from crypto/rand, hex-encoded — the
// same shape mirage.example.yaml recommends via `openssl rand -hex 32`.
// A rand failure aborts rather than shipping a predictable secret.
func generateDashboardToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
