package main

import (
	"fmt"
	"os"

	"github.com/namandhakad712/Mirage/internal/wizard"
)

// cmdInit implements `mirage init`: the guided setup wizard. It asks
// where the site lives (or takes --stack), walks that stack's checklist
// with a live "Test it" at every step that can have one, writes the
// configuration backup-first (every change diffed, ledgered and
// reversible with --undo), and locks enforcement behind a week of LOOK
// mode (enforcement.armed_after — see internal/wizard).
//
// Non-interactive use: --stack (and --domain where a stack needs one)
// answer the questions up front; every check that still lacks input
// skips itself and says so instead of failing setup.
func cmdInit(args []string) int {
	fs, help := newFlagSet("mirage init", "mirage init [--config mirage.yaml] [--stack STACK] [--domain example.com] [--force] [--undo]")
	cfgPath := fs.String("config", "mirage.yaml", "configuration file to write")
	stack := fs.String("stack", "", "your stack, skipping the question: cloudflare|wordpress|nginx|apache|vercel|unknown")
	domain := fs.String("domain", "", "your site's address (example.com), used by the live checks")
	force := fs.Bool("force", false, "run over an existing configuration")
	undo := fs.Bool("undo", false, "undo the last wizard-made change (repeatable)")
	fs, code := parseFlags(fs, help, args)
	if fs == nil {
		return code
	}
	if code := extraArgs(fs); code != exitOK {
		return code
	}

	if *undo {
		if _, err := os.Stat(*cfgPath); err != nil {
			// No config: the state file lives next to it, so there is
			// nothing to undo either. Say that plainly.
			fmt.Fprintf(stderr, "mirage init: --undo: %s does not exist\n", *cfgPath)
			return exitFail
		}
		if err := wizard.Undo(*cfgPath, stdout); err != nil {
			fmt.Fprintf(stderr, "mirage init: %v\n", err)
			return exitFail
		}
		return exitOK
	}

	res, err := wizard.Run(wizard.Options{
		ConfigPath: *cfgPath,
		Stack:      *stack,
		Domain:     *domain,
		Force:      *force,
		In:         os.Stdin,
		Out:        stdout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mirage init: %v\n", err)
		return exitFail
	}
	// A failed or skipped Test-it is reported in the wizard's own
	// summary; the exit code stays 0 so a script running init does not
	// mistake a reported-but-unreachable live check for a broken setup.
	// The stack is echoed for logs: `init --stack nginx` in a script
	// prints what it actually set up.
	fmt.Fprintf(stdout, "mirage init: setup complete (stack: %s, %d change(s) made, all reversible with --undo)\n",
		res.Stack, len(res.Ledger))
	return exitOK
}
