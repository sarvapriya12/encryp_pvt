// Package score measures a findings file against the labelled test corpus
// (ground_truth.jsonl files, one directory per language or file kind). It
// loads and validates the labels, matches findings to labels one-to-one,
// and computes precision, recall, F1, field accuracy, coverage and abstention
// statistics. It never touches stdout, flags or the environment: callers pass
// an fs.FS, options and writers. The rules are documented in
// docs/FINDINGS_SCHEMA.md and must be kept in step with this code.
package score

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// Label values in the corpus.
const (
	LabelTP  = "TP"
	LabelTN  = "TN"
	LabelUNK = "UNK"
)

var (
	labels     = []string{LabelTP, LabelTN, LabelUNK}
	categories = []string{
		"direct", "wrapper", "constant-var", "concat", "config-driven", "comment-only",
		"near-miss", "handwritten", "dead-code", "test-dir", "vendored", "composite",
		"tls", "jwt", "signal", "pq", "manifest", "config", "pem", "non-security", "rng", "kdf",
	}
	contexts   = []string{"security", "non-security", "test", "vendored"}
	evidences  = []string{"called", "implemented", "mentioned"}
	truthFlags = []string{
		"weak", "deprecated", "quantum-vulnerable", "grover-reduced", "pq-safe",
		"hybrid-pq", "missing-crypto", "insecure-config",
	}
)

func oneOf(v string, set []string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

// Expected holds the labelled facts of a TP case. Zero values mean the label
// does not state the field, and a field the label does not state is not scored.
type Expected struct {
	Algorithm string
	Mode      string
	KeyBits   int
	Primitive string
	Padding   string
	Curve     string
	Hash      string
	Evidence  string
}

// Case is one labelled location.
type Case struct {
	ID          string
	Language    string // equals the directory name
	File        string // path inside the language directory
	Path        string // Language + "/" + File: the path findings must use
	Line        int
	Function    string
	Category    string
	Label       string
	Expected    Expected
	ExpectFlags []string
	Context     string
	Resolvable  bool
	TwinOf      string
	Notes       string
}

// answerable reports whether a static tool can state the answer: TP cases that
// are resolvable. A TP case with resolvable:false is treated like UNK.
func (c Case) answerable() bool { return c.Label == LabelTP && c.Resolvable }

// abstain reports whether the correct answer is an explicit "unknown".
func (c Case) abstain() bool { return c.Label == LabelUNK || (c.Label == LabelTP && !c.Resolvable) }

// Truth is the loaded corpus.
type Truth struct {
	Cases     []Case   // sorted by Path, Line, ID
	Languages []string // directory names, sorted
}

// rawCase mirrors one ground_truth.jsonl line. Unknown fields are refused.
type rawCase struct {
	ID          string   `json:"id"`
	Language    string   `json:"language"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Function    *string  `json:"function"`
	Category    string   `json:"category"`
	Label       string   `json:"label"`
	Expected    *rawExp  `json:"expected"`
	ExpectFlags []string `json:"expect_flags"`
	Context     string   `json:"context"`
	Resolvable  *bool    `json:"resolvable"`
	TwinOf      *string  `json:"twin_of"`
	Notes       string   `json:"notes"`
}

type rawExp struct {
	Algorithm string `json:"algorithm"`
	Mode      string `json:"mode"`
	KeyBits   *int   `json:"key_bits"`
	Primitive string `json:"primitive"`
	Padding   string `json:"padding"`
	Curve     string `json:"curve"`
	Hash      string `json:"hash"`
	Evidence  string `json:"evidence"`
}

const truthFile = "ground_truth.jsonl"

// MetadataFile reports whether a path inside a language directory is corpus
// metadata (the label files themselves) rather than a fixture.
func MetadataFile(rel string) bool {
	return rel == truthFile || rel == "cases.json"
}

// LoadTruth reads every <dir>/ground_truth.jsonl under the root of fsys. A
// directory without that file (for example tools/) is skipped. Any invalid
// label, duplicate id or unknown field is an error: the corpus is the yardstick
// and must not be silently misread.
func LoadTruth(fsys fs.FS) (*Truth, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("reading truth directory: %w", err)
	}
	t := &Truth{}
	ids := map[string]string{}
	var problems []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		data, err := fs.ReadFile(fsys, e.Name()+"/"+truthFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading %s/%s: %w", e.Name(), truthFile, err)
		}
		t.Languages = append(t.Languages, e.Name())
		cases, probs := parseDir(e.Name(), data)
		problems = append(problems, probs...)
		for _, c := range cases {
			if prev, dup := ids[c.ID]; dup {
				problems = append(problems, fmt.Sprintf("%s: duplicate case id %q (also in %s)", e.Name(), c.ID, prev))
				continue
			}
			ids[c.ID] = e.Name()
			t.Cases = append(t.Cases, c)
		}
	}
	for _, c := range t.Cases {
		if c.TwinOf != "" {
			if _, ok := ids[c.TwinOf]; !ok {
				problems = append(problems, fmt.Sprintf("%s: twin_of %q does not exist", c.ID, c.TwinOf))
			}
		}
	}
	if len(problems) == 0 && len(t.Languages) == 0 {
		problems = append(problems, "no <dir>/"+truthFile+" found under the truth directory")
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		if len(problems) > maxTruthProblems {
			problems = append(problems[:maxTruthProblems], fmt.Sprintf("... and %d more", len(problems)-maxTruthProblems))
		}
		return nil, errors.New("invalid ground truth:\n  " + strings.Join(problems, "\n  "))
	}
	sort.Slice(t.Cases, func(i, j int) bool {
		a, b := t.Cases[i], t.Cases[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.ID < b.ID
	})
	sort.Strings(t.Languages)
	return t, nil
}

func parseDir(dir string, data []byte) ([]Case, []string) {
	var cases []Case
	var problems []string
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	r := bufio.NewReader(bytes.NewReader(data))
	for n := 1; ; n++ {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			c, probs := parseCase(dir, line)
			for _, p := range probs {
				problems = append(problems, fmt.Sprintf("%s/%s:%d: %s", dir, truthFile, n, p))
			}
			if len(probs) == 0 {
				cases = append(cases, c)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s/%s: %v", dir, truthFile, err))
			break
		}
	}
	return cases, problems
}

func parseCase(dir string, line []byte) (Case, []string) {
	var rc rawCase
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rc); err != nil {
		return Case{}, []string{err.Error()}
	}
	var p []string
	add := func(format string, a ...any) { p = append(p, fmt.Sprintf(format, a...)) }
	if rc.ID == "" {
		add("id is required")
	}
	if rc.Language != dir {
		add("language %q must equal its directory %q", rc.Language, dir)
	}
	switch {
	case rc.File == "":
		add("file is required")
	case strings.Contains(rc.File, `\`) || strings.HasPrefix(rc.File, "/") || path.Clean(rc.File) != rc.File || strings.HasPrefix(rc.File, "../"):
		add("file %q must be a clean relative path with forward slashes", rc.File)
	}
	if rc.Line < 1 {
		add("line must be 1 or greater")
	}
	if !oneOf(rc.Category, categories) {
		add("unknown category %q", rc.Category)
	}
	if !oneOf(rc.Label, labels) {
		add("unknown label %q (want TP, TN or UNK)", rc.Label)
	}
	if !oneOf(rc.Context, contexts) {
		add("unknown context %q", rc.Context)
	}
	for _, f := range rc.ExpectFlags {
		if !oneOf(f, truthFlags) {
			add("unknown flag %q in expect_flags", f)
		}
	}
	if rc.Resolvable == nil {
		add("resolvable is required")
	} else if rc.Label == LabelUNK && *rc.Resolvable {
		add("an UNK case must have resolvable:false")
	}
	if rc.Expected == nil {
		add("expected is required (use {} for TN)")
	}
	c := Case{
		ID: rc.ID, Language: dir, File: rc.File, Path: dir + "/" + rc.File, Line: rc.Line,
		Category: rc.Category, Label: rc.Label, ExpectFlags: append([]string{}, rc.ExpectFlags...),
		Context: rc.Context, Notes: rc.Notes,
	}
	if rc.Resolvable != nil {
		c.Resolvable = *rc.Resolvable
	}
	if rc.Function != nil {
		c.Function = *rc.Function
	}
	if rc.TwinOf != nil {
		c.TwinOf = *rc.TwinOf
	}
	if e := rc.Expected; e != nil {
		c.Expected = Expected{
			Algorithm: e.Algorithm, Mode: e.Mode, Primitive: e.Primitive, Padding: e.Padding,
			Curve: e.Curve, Hash: e.Hash, Evidence: e.Evidence,
		}
		if e.KeyBits != nil {
			if *e.KeyBits < 1 {
				add("expected.key_bits must be positive")
			}
			c.Expected.KeyBits = *e.KeyBits
		}
		if e.Evidence != "" && !oneOf(e.Evidence, evidences) {
			add("unknown expected.evidence %q", e.Evidence)
		}
		if rc.Label == LabelTN && (e.Algorithm != "" || e.Mode != "" || e.Primitive != "") {
			add("a TN case must have an empty expected object")
		}
	}
	sort.Strings(c.ExpectFlags)
	return c, p
}
