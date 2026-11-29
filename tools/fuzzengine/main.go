// Command fuzzengine is the Go side of the cross-engine fuzz harness
// (tools/fuzz_crosscheck.py). It reads a request corpus as JSON on stdin
// and writes one decision per request as JSON on stdout, so the
// orchestrator can prove the Go, TypeScript and Python engines answer
// identically on random traffic. It is a harness, not CLI surface: the
// corpus uses the golden-vector request shape (snake_case), the engine
// holds sessions exactly like the other two ports, and the rule inputs
// come from the same disk-first/embedded chain the CLI uses.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	mirage "github.com/namandhakad712/Mirage"
	"github.com/namandhakad712/Mirage/internal/detect"
	"github.com/namandhakad712/Mirage/internal/model"
)

// fuzzRequest is one corpus request: the golden-vector shape plus the
// per-request allowlist flag the vector harness also carries.
type fuzzRequest struct {
	model.Request
	Allowlisted bool `json:"allowlisted"`
}

func main() {
	var in struct {
		Requests []fuzzRequest `json:"requests"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fmt.Fprintf(os.Stderr, "fuzzengine: decode corpus: %v\n", err)
		os.Exit(1)
	}

	// The canon rule inputs, read exactly like `mirage serve` reads them:
	// disk-first with the embedded snapshot as fallback.
	rules, err := detect.LoadRulesFS(
		mirage.Assets, "data", "spec/decoy-catalog/catalog.yaml",
		[]string{"/wp-login.php", "/wp-admin/", "/checkout", "/cart", "/api/"})
	if err != nil {
		fmt.Fprintf(os.Stderr, "fuzzengine: %v\n", err)
		os.Exit(1)
	}

	engine := detect.New(rules)
	out := make([]map[string]any, 0, len(in.Requests))
	for _, r := range in.Requests {
		d := engine.Decide(r.Request, r.Allowlisted)
		out = append(out, map[string]any{
			"verdict": d.Verdict,
			"score":   d.Score,
			"signals": d.Signals,
			"reason":  d.ReasonCode,
		})
	}

	if err := json.NewEncoder(os.Stdout).Encode(struct {
		Decisions []map[string]any `json:"decisions"`
	}{out}); err != nil {
		fmt.Fprintf(os.Stderr, "fuzzengine: encode: %v\n", err)
		os.Exit(1)
	}
}
