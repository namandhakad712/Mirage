package wizard

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/namandhakad712/Mirage/internal/config"
)

// fixedNow is the wizard's clock in tests: assertions on armed_after and
// the LOOK unlock date are exact, not "about a week".
var fixedNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// runFixture runs the wizard in a fresh temp directory with the given
// stack (and answers piped for the interactive path), returning the
// captured output and the directory.
func runFixture(t *testing.T, stack, answers string, opts Options) (string, string) {
	t.Helper()
	dir := t.TempDir()
	opts.ConfigPath = filepath.Join(dir, "mirage.yaml")
	opts.Out = &strings.Builder{}
	opts.In = strings.NewReader(answers)
	opts.Now = func() time.Time { return fixedNow }
	if opts.NSLookup == nil {
		opts.NSLookup = func(string) ([]string, error) {
			return []string{"dana.ns.cloudflare.com", "rick.ns.cloudflare.com"}, nil
		}
	}
	if opts.HTTPGet == nil {
		opts.HTTPGet = func(string) (*HTTPResp, error) {
			return &HTTPResp{
				Status: http.StatusOK,
				Header: http.Header{"X-Robots-Tag": []string{"noindex, nofollow, noarchive"}},
				Body:   "decoy",
			}, nil
		}
	}
	if stack != "" {
		opts.Stack = stack
	}
	_, err := Run(opts)
	if err != nil {
		t.Fatalf("wizard run: %v", err)
	}
	return opts.Out.(*strings.Builder).String(), dir
}

func TestRunNginxStackFullFlow(t *testing.T) {
	out, dir := runFixture(t, "nginx", "", Options{})

	// The configuration: written, loadable, locked.
	cfg, err := config.Load(filepath.Join(dir, "mirage.yaml"))
	if err != nil {
		t.Fatalf("wizard config does not load: %v", err)
	}
	if cfg.Mode != config.ModeLook {
		t.Errorf("mode = %q, want look (nothing blocked, ever, on day one)", cfg.Mode)
	}
	armed, err := time.Parse(time.RFC3339, cfg.Enforcement.ArmedAfter)
	if err != nil {
		t.Fatalf("armed_after %q is not RFC3339: %v", cfg.Enforcement.ArmedAfter, err)
	}
	if want := fixedNow.Add(lookLockDays * 24 * time.Hour); !armed.Equal(want) {
		t.Errorf("armed_after = %v, want exactly %v (the 7-day LOOK lock)", armed, want)
	}

	// The stack's generated snippet and the wizard's bookkeeping.
	for _, p := range []string{
		filepath.Join(dir, "mirage-generated", "nginx-mirage.conf"),
		filepath.Join(dir, "mirage-wizard.json"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("wizard did not write %s: %v", p, err)
		}
	}
	snip, err := os.ReadFile(filepath.Join(dir, "mirage-generated", "nginx-mirage.conf"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(snip)
	if !strings.Contains(s, "proxy_pass http://127.0.0.1:8080") {
		t.Errorf("nginx snippet lacks the proxy_pass line:\n%s", s)
	}
	if !strings.Contains(s, "X-Forwarded-For $remote_addr") {
		t.Errorf("nginx snippet must forward the client IP, or Mirage scores the proxy instead:\n%s", s)
	}

	// The words a beginner reads.
	for _, want := range []string{
		"You are in LOOK (Watch) mode. Mirage is watching. Nothing is blocked yet.",
		"engine wiring: PASS",
		"mirage init --undo",
		"mirage doctor",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("wizard output lacks %q", want)
		}
	}

	// The state: stack recorded, steps recorded, ledger holds every write.
	st, err := LoadState(filepath.Join(dir, "mirage.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Stack != "nginx" {
		t.Errorf("state stack = %q, want nginx", st.Stack)
	}
	if len(st.Ledger) != 3 { // starter config, nginx snippet, lock rewrite
		t.Errorf("ledger has %d entries, want 3 (config, snippet, lock)", len(st.Ledger))
	}
	if st.LookStartedAt != fixedNow {
		t.Errorf("LookStartedAt = %v, want %v", st.LookStartedAt, fixedNow)
	}
}

func TestRunCloudflareStackWithLiveChecks(t *testing.T) {
	out, dir := runFixture(t, "cloudflare", "", Options{Domain: "example.test"})

	// The verified token path is printed exactly, with its verification
	// date visible — staleness must be visible, not silent.
	if !strings.Contains(out, "My Profile") || !strings.Contains(out, "API Tokens") {
		t.Errorf("output lacks the Cloudflare token path:\n%s", out)
	}
	if !strings.Contains(out, "November 2026") {
		t.Errorf("output lacks the path's verification date")
	}
	// I11: the token instruction must say it never goes into a file.
	if !strings.Contains(out, "never writes this token") {
		t.Errorf("output must state the token stays out of mirage.yaml (I11)")
	}
	// The DNS check ran against the mock and reported Cloudflare.
	if !strings.Contains(out, "Cloudflare nameservers") {
		t.Errorf("output lacks the nameserver confirmation:\n%s", out)
	}
	// The live decoy check passed against the mock.
	if !strings.Contains(out, "live decoy check: PASS") {
		t.Errorf("output lacks a passing live decoy check:\n%s", out)
	}
	w, err := os.ReadFile(filepath.Join(dir, "mirage-generated", "wrangler.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(w), "example.test") {
		t.Errorf("wrangler.toml lacks the domain:\n%s", w)
	}
	if !strings.Contains(string(w), "main = \"dist/worker.js\"") {
		t.Errorf("wrangler.toml lacks the entry point the package actually builds")
	}
}

func TestRunCloudflareWarnsAboutEmailWhenNotOnCloudflare(t *testing.T) {
	out, _ := runFixture(t, "cloudflare", "", Options{
		Domain: "example.test",
		NSLookup: func(string) ([]string, error) {
			return []string{"ns1.example-host.test"}, nil
		},
	})
	for _, want := range []string{"Not yet", "MX", "List first, move second."} {
		if !strings.Contains(out, want) {
			t.Errorf("DNS-safety text lacks %q — email records are the thing a move breaks", want)
		}
	}
}

func TestRunUnknownStackProbesTheDomain(t *testing.T) {
	var asked []string
	out, _ := runFixture(t, "unknown", "", Options{
		Domain: "example.test",
		HTTPGet: func(url string) (*HTTPResp, error) {
			asked = append(asked, url)
			return &HTTPResp{Status: http.StatusNotFound, Header: http.Header{}}, nil
		},
	})
	if len(asked) == 0 {
		t.Fatal("the I-don't-know path must actually probe the domain")
	}
	if !strings.Contains(out, "scouts check first") {
		t.Errorf("output lacks the plain-English probe header:\n%s", out)
	}
	if !strings.Contains(out, "plant a decoy") {
		t.Errorf("output should explain what changes when decoys answer")
	}
	if !strings.Contains(out, "engine wiring: PASS") {
		t.Errorf("the engine probe still runs for the unknown stack")
	}
}

func TestRunApacheStackWritesHtaccess(t *testing.T) {
	_, dir := runFixture(t, "apache", "", Options{})
	raw, err := os.ReadFile(filepath.Join(dir, "mirage-generated", "htaccess-mirage.conf"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, `RewriteRule ^\.env$ http://127.0.0.1:8080/.env [P,L]`) {
		t.Errorf("htaccess rules must escape the dot and proxy with [P,L]:\n%s", s)
	}
	if !strings.Contains(s, "mod_proxy") {
		t.Errorf("htaccess snippet must name its requirement (mod_proxy), or the copy-paste fails silently:\n%s", s)
	}
}

func TestRunVercelStackIsHonest(t *testing.T) {
	out, _ := runFixture(t, "vercel", "", Options{})
	if !strings.Contains(out, "not yet") {
		t.Errorf("the Vercel path must say the adapter is not built, not imply it works:\n%s", out)
	}
}

func TestRunWordPressRedirectsToCloudflarePath(t *testing.T) {
	out, dir := runFixture(t, "wordpress", "", Options{Domain: "example.test"})
	if !strings.Contains(out, "no Mirage plugin for WordPress yet") {
		t.Errorf("WordPress path must state the plugin is not built:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "mirage-generated", "wrangler.toml")); err != nil {
		t.Errorf("WordPress path should walk the Cloudflare steps (no wrangler.toml): %v", err)
	}
}

func TestRunInteractiveStackQuestion(t *testing.T) {
	// Answering "3" on stdin picks nginx; the numbered menu is the
	// beginner's path, not the flags.
	out, dir := runFixture(t, "", "3\n", Options{})
	if !strings.Contains(out, "Where does your site live?") {
		t.Errorf("output lacks the stack question")
	}
	st, err := LoadState(filepath.Join(dir, "mirage.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Stack != "nginx" {
		t.Errorf("stack = %q, want nginx from answer 3", st.Stack)
	}
}

func TestRunRefusesExistingConfigWithoutForce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mirage.yaml")
	if err := os.WriteFile(path, []byte("mode: \"look\"\ndashboard_token: existing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(Options{ConfigPath: path, Stack: "nginx", In: strings.NewReader(""), Out: &strings.Builder{}})
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("err = %v, want the already-exists refusal naming --force", err)
	}
}

func TestRunRejectsUnknownStack(t *testing.T) {
	_, err := Run(Options{
		ConfigPath: filepath.Join(t.TempDir(), "mirage.yaml"),
		Stack:      "holodeck", In: strings.NewReader(""), Out: &strings.Builder{},
	})
	if err == nil || !strings.Contains(err.Error(), "unknown stack") {
		t.Fatalf("err = %v, want unknown stack", err)
	}
}

func TestUndoWalksTheLedgerBackwards(t *testing.T) {
	_, dir := runFixture(t, "nginx", "", Options{})
	path := filepath.Join(dir, "mirage.yaml")
	var out strings.Builder

	// Undo 1: the lock rewrite restores the pre-lock starter.
	if err := Undo(path, &out); err != nil {
		t.Fatalf("undo 1: %v", err)
	}
	cfg, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfg), "armed_after") {
		t.Errorf("after undo 1 the lock must be gone:\n%s", cfg)
	}
	// Undo 2: the snippet is removed (it was wizard-created).
	if err := Undo(path, &out); err != nil {
		t.Fatalf("undo 2: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mirage-generated", "nginx-mirage.conf")); !os.IsNotExist(err) {
		t.Errorf("after undo 2 the snippet must be gone")
	}
	// Undo 3: the starter config is removed.
	if err := Undo(path, &out); err != nil {
		t.Fatalf("undo 3: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("after undo 3 the config must be gone (the wizard created it)")
	}
	// Undo 4: honest empty ledger.
	if err := Undo(path, &out); err == nil || !strings.Contains(err.Error(), "no wizard changes") {
		t.Fatalf("err = %v, want the empty-ledger message", err)
	}
}

func TestLoadStateRejectsWrongVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mirage.yaml")
	if err := os.WriteFile(filepath.Join(dir, "mirage-wizard.json"), []byte(`{"version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadState(path); err == nil || !strings.Contains(err.Error(), "state version") {
		t.Fatalf("LoadState err = %v, want the wrong-version refusal", err)
	}
}

func TestParseStackAnswer(t *testing.T) {
	tests := []struct {
		in   string
		want string // "" = not accepted
	}{
		{"1", "cloudflare"}, {"6", "unknown"}, {"nginx", "nginx"}, {"Nginx", "nginx"},
		{"Cloudflare", "cloudflare"}, {"cloud", "cloudflare"}, {"wordpress", "wordpress"},
		{"0", ""}, {"9", ""}, {"holodeck", ""}, {"", ""},
	}
	for _, tc := range tests {
		if got, ok := parseStackAnswer(tc.in); ok != (tc.want != "") || (ok && got.ID != tc.want) {
			t.Errorf("parseStackAnswer(%q) = %q,%v; want %q", tc.in, got.ID, ok, tc.want)
		}
	}
}

func TestEnforceLockFailsClosedBeforeTheDate(t *testing.T) {
	// The user path: the wizard wrote the lock, the user flips to protect
	// too early, the file refuses to boot. fixedNow + 7 days is the
	// wizard's lock; a day before it must fail closed.
	tomorrow := fixedNow.AddDate(0, 0, 1).UTC().Format(time.RFC3339)
	yaml := "mode: \"protect\"\ndashboard_token: t\nenforcement:\n  enabled: true\n  armed_after: \"" + tomorrow + "\"\n"
	tmp := filepath.Join(t.TempDir(), "locked.yaml")
	if err := os.WriteFile(tmp, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(tmp); err == nil || !strings.Contains(err.Error(), "locked until") {
		t.Fatalf("err = %v, want the locked-until refusal", err)
	}
	// The escape hatch is documented in the message itself.
	if _, err := config.Load(tmp); err == nil || !strings.Contains(err.Error(), "remove enforcement.armed_after") {
		t.Fatalf("err = %v, want the message to name the override", err)
	}
	// And a past date with enabled:true loads fine — the lock released.
	past := fixedNow.AddDate(0, 0, -8).UTC().Format(time.RFC3339)
	yamlPast := strings.Replace(yaml, tomorrow, past, 1)
	tmp2 := filepath.Join(t.TempDir(), "unlocked.yaml")
	if err := os.WriteFile(tmp2, []byte(yamlPast), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(tmp2); err != nil {
		t.Fatalf("a released lock must not block enforcement: %v", err)
	}
}
