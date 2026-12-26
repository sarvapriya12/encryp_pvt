// Package scan is the scan engine: it turns the observations of the readers
// into findings by matching them against the library bindings of the knowledge
// base.
//
// # Pipeline
//
//	walk -> read -> match -> findings
//
// Run walks a repository (internal/core/walk), reads each file with the reader
// of its language (internal/core/observe), matches the observations of a file
// with an Engine, and returns a deterministic findings document plus a stats
// block. Files whose language has no reader are skipped and counted, not
// errors.
//
// # Honesty rules, as implemented here
//
//   - An observation only nominates. A call or a config key becomes a finding
//     only when a binding of the knowledge base names its symbol; nothing in
//     this package knows an algorithm name, a library function or a key size.
//   - Every nominated observation ends resolved, ambiguous (candidates listed)
//     or unknown. A string is resolved by whole-name alias lookup only
//     (knowledge Resolve / ResolveIn), never by searching inside it.
//   - Evidence is mentioned (a name or dependency was seen), called (a bound
//     API was called) or implemented (never produced yet). This package never
//     produces verified.
//   - Findings use the schema of internal/core/finding. Fingerprints come from
//     finding.Finalize and do not depend on line numbers.
//
// The package knows nothing about flags, stdout or the environment.
package scan

import (
	"encrypinv/internal/core/config"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/resolve"
	"encrypinv/internal/core/suppress"
	"encrypinv/internal/core/walk"
)

// Composite handling modes (Options.Composite).
const (
	// CompositeParts reports one finding per component of a composite name:
	// SHA256withRSA yields RSA (role sign, hash SHA-256) and SHA-256 (role hash).
	CompositeParts = "parts"
	// CompositePrimary reports only the primary component (the one whose role
	// is the binding's role); the other components are recorded in its fields.
	CompositePrimary = "primary"
)

// Options configures Match and Run. The zero value is a sensible default.
type Options struct {
	// Progress, when set, is called after each step of the work with the steps
	// done so far and the total. Every file is one step per pass (two passes,
	// one with NoResolve). It is called from several goroutines at once, so it
	// must be safe for that and quick. The result never depends on it.
	Progress func(done, total int)
	// Workers is the number of files read and matched at once. Zero means
	// min(GOMAXPROCS, 8). The result never depends on it.
	Workers int
	// Walk configures the file walk (size cap, git, ignore, symlinks). Its
	// Workers field is overridden by Workers when that is set.
	Walk walk.Options
	// PathPrefix is put in front of every finding path (forward slashes, no
	// leading slash). It lets a scan of a sub-directory produce paths relative
	// to a parent directory, which is what the scorer wants.
	PathPrefix string
	// Composite is CompositeParts (default) or CompositePrimary.
	Composite string
	// Mentions also reports whole-name matches of strings that no binding
	// nominated (literals, constants, config values, dependency names) as
	// findings with evidence "mentioned" and confidence "low". Off by default.
	Mentions bool
	// NoSignals turns the missing-crypto and insecure-configuration signals off
	// (the zero value runs them). Signals are separate findings, flagged
	// missing-crypto or insecure-config, with the wording "possible ...".
	NoSignals bool
	// NoResolve turns the weakness package off: no wrapper summaries, no
	// constants of other files, no config lookup, and each file is read once.
	NoResolve bool
	// Libraries turns the library fallback on: a file in which no call was
	// classified but which imports a module with known crypto APIs gets an
	// unknown finding with evidence "mentioned".
	Libraries bool
	// Config is the parsed .encryp.yml: ignore patterns, declared wrappers,
	// extra bindings, policy. Nil means none. Validate it against the
	// knowledge base before passing it.
	Config *config.Config
	// Suppress holds the suppression sources. The zero value suppresses
	// nothing.
	Suppress Suppression
	// Strict verifies every reader's output with observe.Checked and fails the
	// scan on a violation. For tests and debugging.
	Strict bool
}

// Suppression configures the suppression sources of a run (see package
// suppress). A suppressed finding stays in the result with its marker.
type Suppression struct {
	suppress.Sources
}

// Active reports whether any source is on.
func (s Suppression) Active() bool {
	return s.Inline || len(s.Rules) > 0 || s.Baseline != nil
}

// Stats summarises a run. All maps are keyed by plain strings so that the JSON
// encoding is deterministic (encoding/json sorts map keys).
type Stats struct {
	// WalkSource is "git" or "walk" (how the file list was produced).
	WalkSource string `json:"walk_source"`
	// FilesSeen counts every file the walk listed.
	FilesSeen int `json:"files_seen"`
	// FilesRead counts files that were read and given to a reader.
	FilesRead int `json:"files_read"`
	// Skipped counts files that were not read, by reason: the walk reasons
	// (binary, too-large, unreadable, symlink, ...), "no-reader" (the language
	// has no reader), "unclassified" (no language), "reader-error".
	Skipped map[string]int `json:"skipped"`
	// NoReader counts the files skipped with reason no-reader, by language.
	NoReader map[string]int `json:"no_reader,omitempty"`
	// Observations is the number of valid observations the readers produced.
	Observations int `json:"observations"`
	// InvalidObservations counts observations dropped because they failed
	// observe.Observation.Validate.
	InvalidObservations int `json:"invalid_observations,omitempty"`
	// NameMentionsCapped counts name matches omitted by the per-entity file limit.
	NameMentionsCapped int `json:"name_mentions_capped,omitempty"`
	// Findings counts findings by status (resolved, ambiguous, unknown).
	Findings map[string]int `json:"findings"`
	// Signals counts the findings that are signals (flag missing-crypto or
	// insecure-config); they are included in Total.
	Signals int `json:"signals,omitempty"`
	// Unmodeled counts call sites in known crypto namespaces that no binding
	// matched or consumed.
	Unmodeled int `json:"unmodeled,omitempty"`
	// Total is the number of findings.
	Total int `json:"total"`
	// Resolve says what the weakness package did (nil with NoResolve).
	Resolve *resolve.Stats `json:"resolve,omitempty"`
	// Suppressed counts the suppressed findings by kind (they are included in
	// Total).
	Suppressed map[string]int `json:"suppressed,omitempty"`
	// UnusedSuppressions lists suppressions that matched nothing.
	UnusedSuppressions []string `json:"unused_suppressions,omitempty"`
	// Policy is the policy profile named in .encryp.yml, if any (recorded for
	// the advisor stage; the scanner itself does not judge).
	Policy string `json:"policy,omitempty"`
}

// Result is the outcome of Run.
type Result struct {
	Document finding.Document
	Stats    Stats
	// Warnings are non-fatal problems (unreadable file, reader error), sorted.
	// They never contain absolute paths.
	Warnings []string
}
