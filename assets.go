// Package mirage embeds the shipped rule data: the engine's list files
// (data/), the decoy catalog and the golden vectors. A binary installed
// with `go install` runs with no repository checkout next to it, so the
// CLI reads these inputs from the working directory first — a checkout's
// files, or an operator's overrides, always win — and falls back to this
// release snapshot (cmd/mirage/compose.go chains the two readers).
package mirage

import "embed"

// Assets carries data/, spec/decoy-catalog/catalog.yaml and
// spec/golden-vectors/vectors.json under their repository paths, exactly
// as a checkout lays them out.
//
//go:embed data spec/decoy-catalog/catalog.yaml spec/golden-vectors/vectors.json
var Assets embed.FS
