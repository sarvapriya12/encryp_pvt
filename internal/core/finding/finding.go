// Package finding defines the findings contract (schema v1): the one record
// every scanner stage emits and every consumer (scoring, advisor, exports)
// reads. It knows nothing about flags, stdout or the file system layout of a
// scan; it only validates, orders, fingerprints and encodes findings.
//
// The contract is documented in docs/FINDINGS_SCHEMA.md. The honesty rules
// apply here: an observation ends as resolved, ambiguous (candidates listed)
// or unknown, and a finding never claims more than its evidence level.
package finding

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"encrypinv/internal/core/trace"
)

// SchemaVersion is written into every findings document.
const SchemaVersion = "encryp-inv/findings/v1"
const LegacySchemaVersion = "encryp-inv/findings/v0"

const (
	KindOperation    = "crypto-operation"
	KindControl      = "security-control"
	TriageReview     = "review"
	TriageBackground = "background"
)

// CoverageGap names a file for which the scanner cannot make an inventory claim.
type CoverageGap struct {
	File     string `json:"file"`
	Language string `json:"language,omitempty"`
	Reason   string `json:"reason"`
}

// CoverageFile records the disposition of every file the walker saw.
type CoverageFile struct {
	File                string `json:"file"`
	Language            string `json:"language,omitempty"`
	Kind                string `json:"kind,omitempty"`
	Status              string `json:"status"` // read, partial or skipped
	Reason              string `json:"reason,omitempty"`
	Observations        int    `json:"observations,omitempty"`
	InvalidObservations int    `json:"invalid_observations,omitempty"`
}

// Lead kinds: why a lead was recorded.
const (
	LeadLibraryImport = "library-import"
	LeadUnmodeledCall = "unmodeled-call"
)

// Lead is evidence of a crypto dependency or unmodeled call without a
// classified runtime use.
type Lead struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Kind   string `json:"kind,omitempty"`
	Detail string `json:"detail"`
	// Algorithm names the library a dependency lead is about, when known.
	Algorithm string `json:"algorithm,omitempty"`
	// Symbol and Count are set on unmodeled-call leads (one lead per file and
	// symbol, at the first line).
	Symbol string `json:"symbol,omitempty"`
	Count  int    `json:"count,omitempty"`
}

// Status values: how far an observation was resolved.
const (
	StatusResolved  = "resolved"
	StatusAmbiguous = "ambiguous"
	StatusUnknown   = "unknown"
)

// Evidence levels, weakest first. Only the proof engine (a separate project)
// may ever justify "verified".
var EvidenceLevels = []string{"mentioned", "called", "implemented", "verified"}

// Confidence values. Confidence is categorical on purpose: a number such as
// 0.83 would suggest a calibration this tool does not have.
var Confidences = []string{"high", "medium", "low"}

// Severity values. Severity is separate from confidence and from the rule id.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// PurposeUnknown is the only purpose stated so far.
const PurposeUnknown = "unknown"

// Contexts say where in a repository a finding sits.
var Contexts = []string{"security", "non-security", "test", "vendored"}

// Flags a finding may carry.
var Flags = []string{
	"weak", "deprecated", "quantum-vulnerable", "grover-reduced", "pq-safe",
	"hybrid-pq", "missing-crypto", "insecure-config",
	"possible-quantum-vulnerable", "possible-weak",
}

// Candidate is one possible answer of an ambiguous finding.
type Candidate struct {
	Algorithm string `json:"algorithm"`
	Mode      string `json:"mode,omitempty"`
	KeyBits   int    `json:"key_bits,omitempty"`
	Curve     string `json:"curve,omitempty"`
	Hash      string `json:"hash,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Replacement is advice attached to a finding. It is policy, not fact, and is
// filled by the advisor stage; scoring ignores it.
type Replacement struct {
	To      []string `json:"to,omitempty"`
	Profile string   `json:"profile,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// PolicyVerdict records the dated rule and source behind a policy flag.
type PolicyVerdict struct {
	Profile   string `json:"profile"`
	Rule      string `json:"rule"`
	Kind      string `json:"kind"`
	Effective string `json:"effective"`
	// InForce says the effective date has been reached.
	InForce bool `json:"in_force"`
	// Statement is the rule in the source's own words, which carry limits that
	// Kind alone does not (for example "in FIPS-validated modules").
	Statement string `json:"statement,omitempty"`
	Source    string `json:"source"`
	URL       string `json:"url,omitempty"`
}

// Suppression kinds: where a suppression of a finding was written.
const (
	SuppressInline     = "inline"      // an "encrypp-inv:ignore" comment in the source
	SuppressIgnoreFile = "ignore-file" // a line of the suppressions file
	SuppressBaseline   = "baseline"    // the finding's fingerprint is in the baseline file
)

// SuppressionKinds lists the valid suppression kinds.
var SuppressionKinds = []string{SuppressInline, SuppressIgnoreFile, SuppressBaseline}

// Suppression marks a finding the user chose to set aside. A suppressed
// finding stays in the report (JSON, later SARIF "suppressions") with its
// reason; it is only left out of the --fail-on counts. The tool never
// removes a finding because of a suppression.
type Suppression struct {
	// Kind is inline, ignore-file or baseline.
	Kind string `json:"kind"`
	// Reason is the justification the user wrote ("accepted in baseline" when
	// the baseline entry has none).
	Reason string `json:"reason"`
	// Source says where the suppression is written: "path:line" of the
	// comment or of the suppressions-file line, the baseline file name.
	Source string `json:"source,omitempty"`
}

// Finding is one observation. Zero values mean "not stated" and are omitted
// from the JSON encoding. Field order here is the JSON field order.
type Finding struct {
	ID             string `json:"id,omitempty"`
	Rule           string `json:"rule"`
	Kind           string `json:"kind,omitempty"`
	Triage         string `json:"triage,omitempty"`
	TriageReason   string `json:"triage_reason,omitempty"`
	SeverityReason string `json:"severity_reason,omitempty"`
	Severity       string `json:"severity,omitempty"`
	File           string `json:"file"`
	Line           int    `json:"line"`
	Col            int    `json:"col,omitempty"`
	Function       string `json:"function,omitempty"`
	Algorithm      string `json:"algorithm,omitempty"`
	Mode           string `json:"mode,omitempty"`
	KeyBits        int    `json:"key_bits,omitempty"`
	// Iterations is the work factor of a password-based derivation, when the
	// code states it.
	Iterations int    `json:"iterations,omitempty"`
	Curve      string `json:"curve,omitempty"`
	Hash       string `json:"hash,omitempty"`
	Padding    string `json:"padding,omitempty"`
	Primitive  string `json:"primitive,omitempty"`
	Role       string `json:"role,omitempty"`
	// Purpose is "unknown" when the code does not show what the result is used
	// for; empty means nothing is stated.
	Purpose    string      `json:"purpose,omitempty"`
	Evidence   string      `json:"evidence,omitempty"`
	Flags      []string    `json:"flags,omitempty"`
	Context    string      `json:"context,omitempty"`
	Status     string      `json:"status"`
	Candidates []Candidate `json:"candidates,omitempty"`
	// Trace is one bounded supporting path from source to the operation.
	// It contains locations and symbols, never source values.
	Trace []trace.Step `json:"trace,omitempty"`
	// TraceStatus says whether this is an anchor, a supporting path, one
	// representative of alternatives, or a bounded path that was truncated.
	TraceStatus string `json:"trace_status,omitempty"`
	// AllowedAlgorithms are possibilities from an allowlist, never an assertion
	// that any one of them was selected at runtime.
	AllowedAlgorithms []string        `json:"allowed_algorithms,omitempty"`
	Detail            string          `json:"detail,omitempty"`
	Confidence        string          `json:"confidence,omitempty"`
	Fingerprint       string          `json:"fingerprint,omitempty"`
	Replacement       *Replacement    `json:"replacement,omitempty"`
	Policy            []PolicyVerdict `json:"policy,omitempty"`
	// Suppressed is set when the user suppressed the finding (see Suppression).
	Suppressed *Suppression `json:"suppressed,omitempty"`
	// UnknownNames carries raw unresolved algorithm names from an in-memory scan
	// only. It is excluded from JSON and every other serialized export.
	UnknownNames []string `json:"-"`
}

// Document is a findings file.
type Document struct {
	Schema        string         `json:"schema"`
	Findings      []Finding      `json:"findings"`
	Leads         []Lead         `json:"leads,omitempty"`
	Coverage      []CoverageGap  `json:"coverage_gaps,omitempty"`
	CoverageFiles []CoverageFile `json:"coverage_files,omitempty"`
}

// IsSignal reports whether the finding is a protocol or configuration signal
// (missing protection, insecure setting) rather than an algorithm use. Signals
// may be resolved without naming an algorithm.
func (f Finding) IsSignal() bool {
	for _, fl := range f.Flags {
		if fl == "missing-crypto" || fl == "insecure-config" {
			return true
		}
	}
	return false
}

func oneOf(v string, set []string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

// Validate checks one finding against the schema and returns every problem.
func (f Finding) Validate() []string {
	var p []string
	if f.Rule == "" {
		p = append(p, "rule is required")
	}
	switch {
	case f.File == "":
		p = append(p, "file is required")
	case strings.HasPrefix(f.File, "/") || (len(f.File) > 1 && f.File[1] == ':'):
		p = append(p, fmt.Sprintf("file %q must be repo-relative, not absolute", f.File))
	case strings.Contains(f.File, `\`):
		p = append(p, fmt.Sprintf("file %q must use forward slashes", f.File))
	case path.Clean(f.File) != f.File || f.File == ".." || strings.HasPrefix(f.File, "../"):
		p = append(p, fmt.Sprintf("file %q must be a clean relative path (no ./, //, or ..)", f.File))
	}
	if f.Line < 1 {
		p = append(p, "line must be 1 or greater")
	}
	if f.Col < 0 {
		p = append(p, "col must not be negative")
	}
	if f.KeyBits < 0 {
		p = append(p, "key_bits must not be negative")
	}
	if f.Iterations < 0 {
		p = append(p, "iterations must not be negative")
	}
	if f.Severity != "" && !oneOf(f.Severity, Severities) {
		p = append(p, fmt.Sprintf("unknown severity %q", f.Severity))
	}
	if f.Kind != "" && f.Kind != KindOperation && f.Kind != KindControl {
		p = append(p, fmt.Sprintf("unknown operation kind %q", f.Kind))
	}
	if f.Triage != "" && f.Triage != TriageReview && f.Triage != TriageBackground {
		p = append(p, fmt.Sprintf("unknown triage %q", f.Triage))
	}
	if f.Evidence != "" && !oneOf(f.Evidence, EvidenceLevels) {
		p = append(p, fmt.Sprintf("unknown evidence level %q", f.Evidence))
	}
	if f.Confidence != "" && !oneOf(f.Confidence, Confidences) {
		p = append(p, fmt.Sprintf("unknown confidence %q", f.Confidence))
	}
	if f.Purpose != "" && f.Purpose != PurposeUnknown {
		p = append(p, fmt.Sprintf("unknown purpose %q", f.Purpose))
	}
	if f.Context != "" && !oneOf(f.Context, Contexts) {
		p = append(p, fmt.Sprintf("unknown context %q", f.Context))
	}
	for _, fl := range f.Flags {
		if !oneOf(fl, Flags) {
			p = append(p, fmt.Sprintf("unknown flag %q", fl))
		}
	}
	if f.Fingerprint != "" && !validFingerprint(f.Fingerprint) {
		p = append(p, fmt.Sprintf("malformed fingerprint %q", f.Fingerprint))
	}
	if f.Suppressed != nil {
		if !oneOf(f.Suppressed.Kind, SuppressionKinds) {
			p = append(p, fmt.Sprintf("unknown suppression kind %q", f.Suppressed.Kind))
		}
		if strings.TrimSpace(f.Suppressed.Reason) == "" {
			p = append(p, "a suppression must carry a reason")
		}
	}
	if len(f.Trace) > trace.MaxSteps {
		p = append(p, fmt.Sprintf("trace exceeds %d steps", trace.MaxSteps))
	}
	for i, step := range f.Trace {
		if !step.Valid() {
			p = append(p, fmt.Sprintf("trace[%d] has an invalid source location", i))
		}
	}
	if f.TraceStatus != "" && f.TraceStatus != "anchor-only" && f.TraceStatus != "supporting" &&
		f.TraceStatus != "representative" && f.TraceStatus != "truncated" {
		p = append(p, fmt.Sprintf("unknown trace status %q", f.TraceStatus))
	}
	if f.TraceStatus != "" && len(f.Trace) == 0 {
		p = append(p, "trace_status requires trace steps")
	}
	if f.TraceStatus == "anchor-only" && len(f.Trace) != 1 {
		p = append(p, "anchor-only trace must have one step")
	}
	if f.TraceStatus == "truncated" {
		truncated := false
		for _, step := range f.Trace {
			truncated = truncated || step.Kind == "truncated"
		}
		if !truncated {
			p = append(p, "truncated trace needs a truncation step")
		}
	}
	switch f.Status {
	case StatusResolved:
		if f.Algorithm == "" && !f.IsSignal() && f.Kind != KindControl {
			p = append(p, "a resolved finding must name an algorithm (or be a signal flagged missing-crypto or insecure-config)")
		}
		if len(f.Candidates) > 0 {
			p = append(p, "a resolved finding must not list candidates")
		}
	case StatusAmbiguous:
		if len(f.Candidates) < 2 {
			p = append(p, "an ambiguous finding must list at least two candidates")
		}
		for i, c := range f.Candidates {
			if c.Algorithm == "" {
				p = append(p, fmt.Sprintf("candidates[%d] needs an algorithm", i))
			}
		}
	case StatusUnknown:
		if f.Algorithm != "" {
			p = append(p, "an unknown finding must not name an algorithm")
		}
		if len(f.Candidates) > 0 {
			p = append(p, "an unknown finding must not list candidates")
		}
	case "":
		p = append(p, "status is required (resolved, ambiguous or unknown)")
	default:
		p = append(p, fmt.Sprintf("unknown status %q", f.Status))
	}
	return p
}

// Validate checks the document header and every finding.
func (d *Document) Validate() error {
	var problems []string
	if d.Schema != SchemaVersion && d.Schema != LegacySchemaVersion {
		problems = append(problems, fmt.Sprintf("schema is %q, want %q or %q", d.Schema, SchemaVersion, LegacySchemaVersion))
	}
	for i, f := range d.Findings {
		for _, msg := range f.Validate() {
			problems = append(problems, fmt.Sprintf("findings[%d]: %s", i, msg))
		}
	}
	for i, l := range d.Leads {
		if l.Kind != "" && l.Kind != LeadLibraryImport && l.Kind != LeadUnmodeledCall {
			problems = append(problems, fmt.Sprintf("leads[%d]: unknown lead kind %q", i, l.Kind))
		}
		if l.Count < 0 {
			problems = append(problems, fmt.Sprintf("leads[%d]: count must not be negative", i))
		}
	}
	if len(d.CoverageFiles) > 0 {
		files := map[string]CoverageFile{}
		for i, file := range d.CoverageFiles {
			if file.File == "" || strings.HasPrefix(file.File, "/") || strings.Contains(file.File, `\`) ||
				path.Clean(file.File) != file.File || file.File == ".." || strings.HasPrefix(file.File, "../") ||
				(len(file.File) > 1 && file.File[1] == ':') {
				problems = append(problems, fmt.Sprintf("coverage_files[%d]: invalid file path", i))
			}
			if _, exists := files[file.File]; exists {
				problems = append(problems, fmt.Sprintf("coverage_files[%d]: duplicate file", i))
			}
			files[file.File] = file
			if file.Status != "read" && file.Status != "partial" && file.Status != "skipped" {
				problems = append(problems, fmt.Sprintf("coverage_files[%d]: invalid status %q", i, file.Status))
			}
			if (file.Status == "read") != (file.Reason == "") {
				problems = append(problems, fmt.Sprintf("coverage_files[%d]: status and reason disagree", i))
			}
			if file.Observations < 0 || file.InvalidObservations < 0 {
				problems = append(problems, fmt.Sprintf("coverage_files[%d]: negative observation count", i))
			}
			if file.InvalidObservations > 0 && file.Status != "partial" {
				problems = append(problems, fmt.Sprintf("coverage_files[%d]: invalid observations require partial status", i))
			}
			if file.Status == "skipped" && file.Observations != 0 {
				problems = append(problems, fmt.Sprintf("coverage_files[%d]: skipped file has observations", i))
			}
		}
		gaps := map[string]CoverageGap{}
		for i, gap := range d.Coverage {
			if _, exists := gaps[gap.File]; exists {
				problems = append(problems, fmt.Sprintf("coverage_gaps[%d]: duplicate file", i))
			}
			gaps[gap.File] = gap
			file, ok := files[gap.File]
			if !ok || file.Status == "read" || file.Reason != gap.Reason {
				problems = append(problems, fmt.Sprintf("coverage_gaps[%d]: no matching partial or skipped file", i))
			}
		}
		for _, file := range d.CoverageFiles {
			if file.Status != "read" && file.Reason != "asset" {
				if _, ok := gaps[file.File]; !ok {
					problems = append(problems, fmt.Sprintf("coverage_files %s: missing gap", file.File))
				}
			}
		}
	}
	if len(problems) == 0 {
		return nil
	}
	more := 0
	if len(problems) > maxProblems {
		more = len(problems) - maxProblems
		problems = problems[:maxProblems]
	}
	msg := strings.Join(problems, "\n  ")
	if more > 0 {
		msg += fmt.Sprintf("\n  ... and %d more", more)
	}
	return errors.New("invalid findings file:\n  " + msg)
}

// Decode reads and validates a findings document. Unknown fields are refused:
// the schema is a contract, and a misspelt field would otherwise be silently
// dropped.
func Decode(r io.Reader) (*Document, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("reading findings: %w", err)
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d Document
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("invalid findings file: %w", err)
	}
	if dec.More() {
		return nil, errors.New("invalid findings file: more than one JSON value")
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

// Encode writes the document with findings in canonical order, indented, with
// a trailing newline. The input is not modified.
func Encode(w io.Writer, d Document) error {
	out := Document{Schema: SchemaVersion, Findings: append([]Finding{}, d.Findings...), Leads: append([]Lead{}, d.Leads...), Coverage: append([]CoverageGap{}, d.Coverage...), CoverageFiles: append([]CoverageFile{}, d.CoverageFiles...)}
	Sort(out.Findings)
	sort.Slice(out.Leads, func(i, j int) bool {
		a, b := out.Leads[i], out.Leads[j]
		for _, c := range []int{
			cmpStr(a.File, b.File), cmpInt(a.Line, b.Line), cmpStr(a.Kind, b.Kind),
			cmpStr(a.Symbol, b.Symbol), cmpStr(a.Detail, b.Detail), cmpStr(a.Algorithm, b.Algorithm),
			cmpInt(a.Count, b.Count),
		} {
			if c != 0 {
				return c < 0
			}
		}
		return false
	})
	sort.Slice(out.Coverage, func(i, j int) bool { return out.Coverage[i].File < out.Coverage[j].File })
	sort.Slice(out.CoverageFiles, func(i, j int) bool { return out.CoverageFiles[i].File < out.CoverageFiles[j].File })
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

func cmpStr(a, b string) int { return strings.Compare(a, b) }

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// less is the canonical order: path, line, column, rule, then every other
// identifying field so that the order is total and output is deterministic.
func less(a, b Finding) bool {
	for _, c := range []int{
		cmpStr(a.File, b.File), cmpInt(a.Line, b.Line), cmpInt(a.Col, b.Col), cmpStr(a.Rule, b.Rule),
		cmpStr(a.Algorithm, b.Algorithm), cmpStr(a.Mode, b.Mode), cmpInt(a.KeyBits, b.KeyBits),
		cmpStr(a.Curve, b.Curve), cmpStr(a.Hash, b.Hash), cmpStr(a.Padding, b.Padding),
		cmpStr(a.Function, b.Function), cmpStr(a.Role, b.Role), cmpStr(a.Status, b.Status),
		cmpStr(a.Detail, b.Detail), cmpStr(a.ID, b.ID),
	} {
		if c != 0 {
			return c < 0
		}
	}
	return false
}

// Sort puts findings in canonical order (path, line, column, rule, ...).
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool { return less(fs[i], fs[j]) })
}

const fingerprintPrefix = "fp0-"

func validFingerprint(s string) bool {
	if !strings.HasPrefix(s, fingerprintPrefix) || len(s) != len(fingerprintPrefix)+32 {
		return false
	}
	_, err := hex.DecodeString(s[len(fingerprintPrefix):])
	return err == nil
}

// baseKey is what identifies a finding independent of where in the file it
// sits: rule, file, function, what it says and how resolved it is. Line and
// column are excluded on purpose (editing code above a finding must not change
// its identity), and so are severity, confidence, evidence, flags, context and
// replacement, which are judgements that can change without the finding being a
// different one.
func baseKey(f Finding) string {
	return strings.Join([]string{
		f.Rule, f.File, f.Function, f.Algorithm, f.Mode, fmt.Sprint(f.KeyBits),
		f.Curve, f.Hash, f.Padding, f.Role, f.Status,
	}, "\x1f")
}

// Finalize sorts the findings into canonical order and assigns fingerprints
// and ids. Findings with an identical base key (for example two AES-ECB calls
// in one function) are told apart by their order of appearance, so the
// fingerprint still survives edits that only shift line numbers. IDs are "F"
// plus the position in canonical order and are only stable within one run.
func Finalize(fs []Finding) {
	Sort(fs)
	seen := map[string]int{}
	for i := range fs {
		k := baseKey(fs[i])
		n := seen[k]
		seen[k] = n + 1
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x1e%d", k, n)))
		fs[i].Fingerprint = fingerprintPrefix + hex.EncodeToString(sum[:16])
		fs[i].ID = fmt.Sprintf("F%04d", i+1)
	}
}
