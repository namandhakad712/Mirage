package main

import (
	"fmt"
	"time"

	"github.com/namandhakad712/Mirage/internal/config"
	"github.com/namandhakad712/Mirage/internal/wizard"
)

// wizardChecks are the two wizard-shaped health checks `mirage doctor`
// adds after a setup: is the wizard's state coherent with the config,
// and how long until the LOOK lock releases enforcement.
//
// Both explain rather than judge where possible: a state file that was
// never written (setup by hand, not by the wizard) is fine; a lock that
// is still counting is the product working as promised, not a failure.
func wizardChecks(cfgPath string, cfg *config.Config) []check {
	var checks []check

	st, err := wizard.LoadState(cfgPath)
	switch {
	case err != nil:
		checks = append(checks, check{Name: "wizard state", OK: false, Detail: err.Error()})
	case st.Stack == "":
		// No stack chosen: either setup never ran the wizard or it was
		// interrupted before the first question was answered. The
		// configuration itself is already validated by the config check,
		// so this is informational.
		checks = append(checks, check{Name: "wizard state", OK: true,
			Detail: "no wizard state (hand-written setup or wizard never ran) — fine, the config stands on its own"})
	default:
		checks = append(checks, check{Name: "wizard state", OK: true, Detail: fmt.Sprintf(
			"stack %s, %d step(s) done, %d reversible change(s) in the ledger (mirage init --undo)",
			st.Stack, len(st.Steps), len(st.Ledger))})
	}

	if cfg.Enforcement.ArmedAfter == "" {
		return checks
	}
	armed, err := time.Parse(time.RFC3339, cfg.Enforcement.ArmedAfter)
	if err != nil {
		// Validate already rejects this before doctor could run through
		// a normal boot; reaching it here means a config path that
		// skipped Validate. Report it as what it is.
		checks = append(checks, check{Name: "enforce lock", OK: false, Detail: fmt.Sprintf(
			"armed_after %q is not an RFC3339 date — the config loader would refuse this at boot", cfg.Enforcement.ArmedAfter)})
		return checks
	}
	if time.Now().Before(armed) {
		days := int(time.Until(armed).Hours() / 24)
		until := time.Until(armed)
		if days >= 1 {
			checks = append(checks, check{Name: "enforce lock", OK: true, Detail: fmt.Sprintf(
				"LOOK week: enforcement unlocks in %d day(s), on %s (mirage refuses enforcement before — this is the wizard's promise, not an error)",
				days, armed.Format("January 2, 2006"))})
		} else {
			checks = append(checks, check{Name: "enforce lock", OK: true, Detail: fmt.Sprintf(
				"LOOK week: enforcement unlocks in %s, on %s", until.Round(time.Hour), armed.Format("January 2, 2006"))})
		}
	} else {
		checks = append(checks, check{Name: "enforce lock", OK: true, Detail: fmt.Sprintf(
			"unlocked since %s — protect mode may be enabled whenever you decide to",
			armed.Format("January 2, 2006"))})
	}
	return checks
}
