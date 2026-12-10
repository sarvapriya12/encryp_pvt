// Package suppress lets the user set findings aside, with a reason, without
// the tool ever hiding them. There are three sources, tried in this order:
//
//  1. inline: a comment "encryp-inv:ignore <rule> -- reason" on the line of the
//     finding, or alone on the line above it;
//  2. the suppressions file (".encrypinv-suppressions"): one line per rule,
//     "<path pattern> <rule> -- reason";
//  3. the baseline: a JSON file of fingerprints written by --write-baseline,
//     for accepting everything found so far and failing only on new findings.
//
// A suppressed finding keeps all its fields and gains a Suppressed marker
// (kind, reason, source). It stays in the JSON output and is shown on request;
// the only effect is that --fail-on does not count it. A suppression without
// a reason is refused: an inline comment without a reason is reported as a
// warning and does not suppress; a suppressions-file line without a reason is
// a usage error.
//
// A rule is matched against the finding's rule id: exact, "prefix*" (a
// trailing star), or "*" / "all" for every rule. Nothing here knows an
// algorithm.
package suppress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/walk"
)

// IgnoreFileName is the default name of the suppressions file at the scan root.
const IgnoreFileName = ".encrypinv-suppressions"

// DirectivePrefix is the text that starts an inline suppression.
const DirectivePrefix = "encryp-inv:ignore"

// BaselineSchema is the schema string of a baseline file.
const BaselineSchema = "encryp-inv/baseline/v0"

// DefaultBaselineReason is the reason of a baseline entry that has none.
const DefaultBaselineReason = "accepted in the baseline"

// RuleMatch reports whether a rule pattern covers a rule id.
func RuleMatch(pattern, rule string) bool {
	switch {
	case pattern == "*" || pattern == "all":
		return true
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(rule, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == rule
}

// ---- suppressions file ------------------------------------------------------

// Rule is one line of the suppressions file.
type Rule struct {
	Line    int
	Pattern string // path pattern, .gitignore syntax
	Rule    string
	Reason  string
	m       *walk.Matcher
}

// Error is a malformed suppressions or baseline file.
type Error struct {
	File string
	Line int
	Msg  string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg)
	}
	return fmt.Sprintf("%s: %s", e.File, e.Msg)
}

// ParseIgnoreFile reads a suppressions file. Blank lines and lines starting
// with # are skipped. Every other line is "<path pattern> <rule> -- <reason>":
// the pattern has no spaces (the .gitignore syntax of the walker), the rule is
// a rule id, a "prefix*" or "*", the reason is required.
func ParseIgnoreFile(name string, data []byte) ([]Rule, error) {
	var out []Rule
	text := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	for i, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		head, reason, hasReason := strings.Cut(line, "--")
		fields := strings.Fields(head)
		switch {
		case len(fields) != 2:
			return nil, &Error{File: name, Line: i + 1, Msg: fmt.Sprintf("expected \"<path pattern> <rule> -- <reason>\", got %q", line)}
		case !hasReason || strings.TrimSpace(reason) == "":
			return nil, &Error{File: name, Line: i + 1, Msg: "a suppression needs a reason after \"--\""}
		}
		m := walk.NewMatcher()
		m.Add("", []byte(fields[0]+"\n"))
		out = append(out, Rule{Line: i + 1, Pattern: fields[0], Rule: fields[1], Reason: strings.TrimSpace(reason), m: m})
	}
	return out, nil
}

// ---- baseline --------------------------------------------------------------

// BaselineEntry is one accepted finding. Only the fingerprint decides; the
// other fields are there for the human who reads the file.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	Rule        string `json:"rule"`
	File        string `json:"file"`
	Algorithm   string `json:"algorithm,omitempty"`
	Reason      string `json:"reason"`
}

// Baseline is a set of accepted findings keyed by fingerprint.
type Baseline struct {
	Schema  string          `json:"schema"`
	Entries []BaselineEntry `json:"findings"`
	byFP    map[string]BaselineEntry
}

// ParseBaseline reads a baseline file. Unknown fields, a wrong schema string
// and a malformed fingerprint are errors.
func ParseBaseline(name string, data []byte) (*Baseline, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	dec.DisallowUnknownFields()
	var b Baseline
	if err := dec.Decode(&b); err != nil {
		return nil, &Error{File: name, Msg: "not a valid baseline file: " + err.Error()}
	}
	if dec.More() {
		return nil, &Error{File: name, Msg: "not a valid baseline file: more than one JSON value"}
	}
	if b.Schema != BaselineSchema {
		return nil, &Error{File: name, Msg: fmt.Sprintf("schema is %q, want %q", b.Schema, BaselineSchema)}
	}
	b.byFP = map[string]BaselineEntry{}
	for i, e := range b.Entries {
		if !strings.HasPrefix(e.Fingerprint, "fp0-") || len(e.Fingerprint) != 36 {
			return nil, &Error{File: name, Msg: fmt.Sprintf("findings[%d]: malformed fingerprint %q", i, e.Fingerprint)}
		}
		if _, dup := b.byFP[e.Fingerprint]; dup {
			return nil, &Error{File: name, Msg: fmt.Sprintf("findings[%d]: fingerprint %s listed twice", i, e.Fingerprint)}
		}
		if strings.TrimSpace(e.Reason) == "" {
			e.Reason = DefaultBaselineReason
			b.Entries[i] = e
		}
		b.byFP[e.Fingerprint] = e
	}
	return &b, nil
}

// NewBaseline builds a baseline from findings. Findings already suppressed
// inline or by the suppressions file are left out (they have their own
// reason); findings the old baseline suppressed keep their reason.
func NewBaseline(fs []finding.Finding) *Baseline {
	b := &Baseline{Schema: BaselineSchema, byFP: map[string]BaselineEntry{}}
	for _, f := range fs {
		if f.Fingerprint == "" {
			continue
		}
		reason := DefaultBaselineReason
		if f.Suppressed != nil {
			if f.Suppressed.Kind != finding.SuppressBaseline {
				continue
			}
			reason = f.Suppressed.Reason
		}
		e := BaselineEntry{Fingerprint: f.Fingerprint, Rule: f.Rule, File: f.File, Algorithm: f.Algorithm, Reason: reason}
		if _, dup := b.byFP[e.Fingerprint]; dup {
			continue
		}
		b.byFP[e.Fingerprint] = e
		b.Entries = append(b.Entries, e)
	}
	sort.Slice(b.Entries, func(i, j int) bool {
		x, y := b.Entries[i], b.Entries[j]
		if x.File != y.File {
			return x.File < y.File
		}
		if x.Rule != y.Rule {
			return x.Rule < y.Rule
		}
		return x.Fingerprint < y.Fingerprint
	})
	return b
}

// Write encodes the baseline, indented, with a trailing newline.
func (b *Baseline) Write(w io.Writer) error {
	out := Baseline{Schema: BaselineSchema, Entries: b.Entries}
	if out.Entries == nil {
		out.Entries = []BaselineEntry{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

// ---- applying -------------------------------------------------------------

// Sources are the suppression sources of a scan.
type Sources struct {
	// Inline turns the inline comments on.
	Inline bool
	// IgnoreFile are the rules of the suppressions file and its display name.
	Rules    []Rule
	RulesSrc string
	// Baseline is the accepted set, BaselineSrc its display name.
	Baseline    *Baseline
	BaselineSrc string
	// Lines returns the lines of a repo-relative file (without the path
	// prefix) for the inline comments; ok is false when it cannot be read.
	Lines func(file string) (lines []string, ok bool)
}

// Stats counts what Apply did.
type Stats struct {
	// ByKind counts suppressed findings by kind.
	ByKind map[string]int
	// Unused lists the suppressions-file lines and baseline entries that
	// matched nothing (stale suppressions), as messages.
	Unused []string
}

// Total is the number of suppressed findings.
func (s Stats) Total() int {
	n := 0
	for _, c := range s.ByKind {
		n += c
	}
	return n
}

// Apply marks the findings that a suppression covers. It changes the slice in
// place and never removes a finding. strip turns a finding's path into the
// repo-relative path used to read the file (it removes the scan's path
// prefix). It returns the statistics and warnings (an inline directive
// without a reason, a directive naming no rule).
func Apply(fs []finding.Finding, src Sources, strip func(string) string) (Stats, []string) {
	st := Stats{ByKind: map[string]int{}}
	var warnings []string
	if strip == nil {
		strip = func(s string) string { return s }
	}
	type fileDirs struct {
		dirs []directive
		ok   bool
	}
	cache := map[string]*fileDirs{}
	dirsOf := func(file string) *fileDirs {
		if d, ok := cache[file]; ok {
			return d
		}
		d := &fileDirs{}
		cache[file] = d
		if src.Lines == nil {
			return d
		}
		lines, ok := src.Lines(strip(file))
		if !ok {
			return d
		}
		d.ok = true
		var w []string
		d.dirs, w = parseDirectives(file, lines)
		warnings = append(warnings, w...)
		return d
	}
	usedRule := map[int]bool{}
	usedBase := map[string]bool{}
	usedDir := map[string]bool{}
	for i := range fs {
		f := &fs[i]
		if src.Inline {
			if d := dirsOf(f.File); d.ok {
				if dir, ok := matchDirective(d.dirs, *f); ok {
					f.Suppressed = &finding.Suppression{Kind: finding.SuppressInline, Reason: dir.reason, Source: fmt.Sprintf("%s:%d", f.File, dir.line)}
					st.ByKind[finding.SuppressInline]++
					usedDir[fmt.Sprintf("%s:%d", f.File, dir.line)] = true
					continue
				}
			}
		}
		matched := false
		for ri, r := range src.Rules {
			if RuleMatch(r.Rule, f.Rule) && r.m.Ignored(strip(f.File), false) {
				f.Suppressed = &finding.Suppression{Kind: finding.SuppressIgnoreFile, Reason: r.Reason, Source: fmt.Sprintf("%s:%d", src.RulesSrc, r.Line)}
				st.ByKind[finding.SuppressIgnoreFile]++
				usedRule[ri] = true
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		if src.Baseline != nil {
			if e, ok := src.Baseline.byFP[f.Fingerprint]; ok {
				f.Suppressed = &finding.Suppression{Kind: finding.SuppressBaseline, Reason: e.Reason, Source: src.BaselineSrc}
				st.ByKind[finding.SuppressBaseline]++
				usedBase[e.Fingerprint] = true
			}
		}
	}
	for ri, r := range src.Rules {
		if !usedRule[ri] {
			st.Unused = append(st.Unused, fmt.Sprintf("%s:%d: the suppression %q for %s matched no finding", src.RulesSrc, r.Line, r.Rule, r.Pattern))
		}
	}
	if src.Baseline != nil {
		for _, e := range src.Baseline.Entries {
			if !usedBase[e.Fingerprint] {
				st.Unused = append(st.Unused, fmt.Sprintf("%s: the baseline entry %s (%s in %s) matched no finding", src.BaselineSrc, e.Fingerprint, e.Rule, e.File))
			}
		}
	}
	sort.Strings(warnings)
	sort.Strings(st.Unused)
	return st, warnings
}

// ErrNoReason is returned by ParseDirective for a directive without a reason.
var ErrNoReason = errors.New("an inline suppression needs a reason: encryp-inv:ignore <rule> -- <reason>")
