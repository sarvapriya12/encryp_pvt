// Package verify lets a finding reach the evidence level "verified" without
// importing the proof engine. It reads the JSON evidence files the proof engine
// (a separate project, never imported) writes with `encryp prove
// --evidence-dir`, validates them, and promotes a finding only when an evidence
// file proves the very function the finding sits in, for the very bytes of the
// scanned source file.
//
// The contract this package understands is written down in
// docs/PROOF_INTEGRATION.md. The rules are fail-closed:
//
//   - an evidence file whose schema_version is not in SupportedSchemas is
//     rejected, never interpreted;
//   - an unreadable, malformed or internally inconsistent file is rejected with
//     a reason and ignored, and never makes the rest of the directory unusable;
//   - "verified" needs a SHA-256 of the scanned file bytes (and of every
//     sibling file the proof covered) that equals the hash recorded in the
//     evidence, so a changed file never inherits "verified";
//   - the scope text is copied verbatim from the evidence file and never
//     widened, summarised or reworded.
//
// Evidence files are not signed by the proof engine. This package therefore
// cannot prove who wrote a file; Options.Digests and Options.Pins let a caller
// pin what it trusts. See the document for the threat model.
package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// SupportedSchemas lists the evidence schema_version values this package
// accepts. The proof engine's own Attempt.SchemaVersion is "0.6" (verified in
// internal/kernel/prove.go, 2026-12-09). Any other value is rejected.
var SupportedSchemas = []string{"0.6"}

// Limits that keep a hostile evidence directory from costing memory or time.
const (
	// MaxEvidenceBytes is the largest evidence file that is read.
	MaxEvidenceBytes = 4 << 20
	// MaxEvidenceFiles is the most *.json files LoadDir looks at.
	MaxEvidenceFiles = 5000
	// maxClaimBytes bounds the scope text; a longer claim is rejected, not cut.
	maxClaimBytes = 256
	// maxFileHashes bounds target.file_hashes.
	maxFileHashes = 512
)

// Languages in evidence files. The proof engine omits "language" for Go.
const (
	LangGo     = "go"
	LangPython = "python"
	LangLLVMIR = "llvm-ir"
)

// FileHash is one "name:sha256" entry of target.file_hashes.
type FileHash struct {
	Name   string // base name, no directory
	SHA256 string // 64 lowercase hex digits of the file bytes
}

// Evidence is one validated proof attempt. Only fields this package relies on
// are kept. All strings are copied verbatim from the evidence file.
type Evidence struct {
	// ID is "ev-" plus the first 16 hex digits of the SHA-256 of the evidence
	// file bytes: a content address, so a report that cites it cites exactly
	// the file that was read.
	ID            string
	File          string // evidence file name (base name)
	Digest        string // full SHA-256 of the evidence file bytes
	SchemaVersion string

	ModelID          string // spec.id
	ModelVersion     string // spec.version
	ModelFingerprint string // spec.fingerprint
	Algorithm        string // spec.algorithm
	Variant          string // spec.variant
	SpecScope        string // spec.scope (short token such as "compress")
	Contract         string
	// Claim is verified_claim: the one sentence the proof engine's claim gate
	// allows. It is the scope text shown to the user, verbatim.
	Claim string

	Language   string // LangGo, LangPython or LangLLVMIR
	TargetDir  string // target.dir as recorded (may be an absolute path of the prover's machine)
	Symbol     string // target.symbol
	Tags       []string
	GOOS       string
	GOARCH     string
	FileHashes []FileHash
}

// Reject is an evidence file that was not used, with the reason.
type Reject struct {
	File   string
	Reason string
}

// Options configure loading and matching. The zero value is valid.
type Options struct {
	// Pins, when non-nil, restricts accepted evidence to models listed here:
	// model id -> expected spec.fingerprint. Evidence for any other model, or
	// with another fingerprint, is rejected. The proof engine pins model
	// fingerprints in its own contract registry; this is the way for a caller
	// who holds those pins to enforce them without importing the engine.
	Pins map[string]string
	// Digests, when non-nil, restricts accepted evidence to files listed here:
	// file name -> SHA-256 (hex) of the file bytes. It is the only defence
	// against a forged or edited evidence file, because the proof engine does
	// not sign its output. A file that is not listed, or whose digest differs,
	// is rejected.
	Digests map[string]string
	// SameAlgorithm decides whether a finding's algorithm names the same
	// algorithm as the evidence's spec.algorithm. The default compares the two
	// names after folding case and treating "_" and " " as "-" (whole names
	// only, never substrings). A caller with the knowledge base can inject a
	// stricter or smarter resolver.
	SameAlgorithm func(findingAlgorithm, evidenceAlgorithm string) bool
}

func (o Options) sameAlgorithm(a, b string) bool {
	if o.SameAlgorithm != nil {
		return o.SameAlgorithm(a, b)
	}
	return normName(a) != "" && normName(a) == normName(b)
}

func normName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.Map(func(r rune) rune {
		if r == '_' || r == ' ' {
			return '-'
		}
		return r
	}, s)
}

// wire is the subset of the proof engine's Attempt that is decoded. Unknown
// fields are ignored on purpose: the engine may add fields within a schema
// version; what this package relies on is checked below.
type wire struct {
	SchemaVersion string `json:"schema_version"`
	Spec          struct {
		ID          string `json:"id"`
		Version     string `json:"version"`
		Fingerprint string `json:"fingerprint"`
		Algorithm   string `json:"algorithm"`
		Variant     string `json:"variant"`
		Scope       string `json:"scope"`
	} `json:"spec"`
	Contract string `json:"contract"`
	Target   struct {
		Dir        string   `json:"dir"`
		Symbol     string   `json:"symbol"`
		Tags       []string `json:"tags"`
		GOOS       string   `json:"goos"`
		GOARCH     string   `json:"goarch"`
		Language   string   `json:"language"`
		FileHashes []string `json:"file_hashes"`
	} `json:"target"`
	Status      string          `json:"status"`
	Unsupported json.RawMessage `json:"unsupported"`
	Obligations []struct {
		ID             string          `json:"id"`
		Status         string          `json:"status"`
		Counterexample json.RawMessage `json:"counterexample"`
	} `json:"obligations"`
	VerifiedClaim string `json:"verified_claim"`
}

// Parse validates one evidence file. name is the file's base name (recorded in
// the result and used for digest pinning); raw is its content. On success the
// returned Evidence satisfies every rule in docs/PROOF_INTEGRATION.md; on
// failure the error says which rule was broken. Parse never panics.
func Parse(name string, raw []byte, opts Options) (*Evidence, error) {
	if len(raw) > MaxEvidenceBytes {
		return nil, fmt.Errorf("evidence file is larger than %d bytes", MaxEvidenceBytes)
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if opts.Digests != nil {
		want, ok := opts.Digests[name]
		if !ok {
			return nil, errors.New("file is not in the pinned digest list")
		}
		if !strings.EqualFold(strings.TrimSpace(want), digest) {
			return nil, errors.New("sha256 of the file differs from the pinned digest (file was changed after it was pinned)")
		}
	}
	body := bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	dec := json.NewDecoder(bytes.NewReader(body))
	var w wire
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("not a proof attempt: %v", err)
	}
	if dec.More() {
		return nil, errors.New("not a proof attempt: more than one JSON value")
	}
	if !contains(SupportedSchemas, w.SchemaVersion) {
		return nil, fmt.Errorf("unsupported schema_version %q (supported: %s)", clip(w.SchemaVersion), strings.Join(SupportedSchemas, ", "))
	}
	if w.Status != "proved" {
		return nil, fmt.Errorf("status is %q, not \"proved\"", clip(w.Status))
	}
	if len(w.Unsupported) > 0 && string(bytes.TrimSpace(w.Unsupported)) != "null" {
		return nil, errors.New("the attempt reports an unsupported construct")
	}
	if len(w.Obligations) == 0 {
		return nil, errors.New("the attempt lists no obligations")
	}
	for i, o := range w.Obligations {
		if o.Status != "proved" {
			return nil, fmt.Errorf("obligation %d (%s) has status %q, not \"proved\"", i, clip(o.ID), clip(o.Status))
		}
		if len(o.Counterexample) > 0 && string(bytes.TrimSpace(o.Counterexample)) != "null" {
			return nil, fmt.Errorf("obligation %d (%s) carries a counterexample", i, clip(o.ID))
		}
	}
	if w.Contract == "" {
		return nil, errors.New("the attempt names no contract")
	}
	claim := w.VerifiedClaim
	if claim == "" {
		return nil, errors.New("verified_claim is empty (the claim gate did not entitle this attempt)")
	}
	if err := checkText("verified_claim", claim, maxClaimBytes); err != nil {
		return nil, err
	}
	for _, f := range []struct{ n, v string }{
		{"spec.id", w.Spec.ID}, {"spec.algorithm", w.Spec.Algorithm}, {"spec.scope", w.Spec.Scope}, {"target.symbol", w.Target.Symbol},
	} {
		if err := checkText(f.n, f.v, maxClaimBytes); err != nil {
			return nil, err
		}
		if f.v == "" {
			return nil, fmt.Errorf("%s is empty", f.n)
		}
	}
	for _, f := range []struct{ n, v string }{
		{"spec.version", w.Spec.Version}, {"spec.variant", w.Spec.Variant}, {"contract", w.Contract},
		{"target.goos", w.Target.GOOS}, {"target.goarch", w.Target.GOARCH},
	} {
		if err := checkText(f.n, f.v, maxClaimBytes); err != nil {
			return nil, err
		}
	}
	for _, t := range w.Target.Tags {
		if err := checkText("target.tags", t, maxClaimBytes); err != nil {
			return nil, err
		}
	}
	if !isHex64(w.Spec.Fingerprint) {
		return nil, errors.New("spec.fingerprint is not 64 lowercase hex digits")
	}
	if opts.Pins != nil {
		fp, ok := opts.Pins[w.Spec.ID]
		switch {
		case !ok:
			return nil, fmt.Errorf("model %q is not in the pinned model list", clip(w.Spec.ID))
		case fp != w.Spec.Fingerprint:
			return nil, fmt.Errorf("model %q has fingerprint %s, the pinned fingerprint is %s", clip(w.Spec.ID), w.Spec.Fingerprint, fp)
		}
	}

	lang := w.Target.Language
	if lang == "" {
		lang = LangGo
	}
	var ext string
	switch lang {
	case LangGo:
		ext = ".go"
	case LangPython:
		ext = ".py"
	case LangLLVMIR:
		ext = ".ll"
	default:
		return nil, fmt.Errorf("unsupported target.language %q", clip(w.Target.Language))
	}
	if n := len(w.Target.FileHashes); n == 0 || n > maxFileHashes {
		return nil, fmt.Errorf("target.file_hashes has %d entries (need 1 to %d)", n, maxFileHashes)
	}
	var hashes []FileHash
	seen := map[string]bool{}
	for _, e := range w.Target.FileHashes {
		i := strings.LastIndexByte(e, ':')
		if i <= 0 {
			return nil, fmt.Errorf("file_hashes entry %q is not name:sha256", clip(e))
		}
		fh := FileHash{Name: e[:i], SHA256: e[i+1:]}
		if !isHex64(fh.SHA256) {
			return nil, fmt.Errorf("file_hashes entry %q has a malformed sha256", clip(e))
		}
		if !safeBaseName(fh.Name) || !strings.HasSuffix(strings.ToLower(fh.Name), ext) {
			return nil, fmt.Errorf("file_hashes name %q is not a plain %s file name", clip(fh.Name), ext)
		}
		if seen[fh.Name] {
			return nil, fmt.Errorf("file_hashes lists %q twice", clip(fh.Name))
		}
		seen[fh.Name] = true
		hashes = append(hashes, fh)
	}
	if lang != LangGo {
		// A lifted function is bound to exactly the one file that was read.
		if len(hashes) != 1 {
			return nil, fmt.Errorf("a %s attempt must list exactly one file hash, has %d", lang, len(hashes))
		}
		if base := baseOfAny(w.Target.Dir); base != hashes[0].Name {
			return nil, fmt.Errorf("target.dir names %q but the hashed file is %q", clip(base), clip(hashes[0].Name))
		}
	}
	return &Evidence{
		ID: "ev-" + digest[:16], File: name, Digest: digest, SchemaVersion: w.SchemaVersion,
		ModelID: w.Spec.ID, ModelVersion: w.Spec.Version, ModelFingerprint: w.Spec.Fingerprint,
		Algorithm: w.Spec.Algorithm, Variant: w.Spec.Variant, SpecScope: w.Spec.Scope,
		Contract: w.Contract, Claim: claim,
		Language: lang, TargetDir: w.Target.Dir, Symbol: w.Target.Symbol,
		Tags: append([]string(nil), w.Target.Tags...), GOOS: w.Target.GOOS, GOARCH: w.Target.GOARCH,
		FileHashes: hashes,
	}, nil
}

// LoadDir reads every *.json file directly inside dir (no recursion; only
// regular files are read, a symlink is rejected) and returns the usable evidence plus a reject list. An unreadable
// directory is the only error; a bad file never fails the load. Results are in
// file-name order, so equal directories give equal output.
func LoadDir(dir string, opts ...Options) (*Index, []Reject, error) {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("reading evidence directory: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var rejects []Reject
	if len(names) > MaxEvidenceFiles {
		rejects = append(rejects, Reject{File: "(directory)", Reason: fmt.Sprintf("%d evidence files; only the first %d (by name) were read", len(names), MaxEvidenceFiles)})
		names = names[:MaxEvidenceFiles]
	}
	var evs []*Evidence
	for _, n := range names {
		raw, err := readLimited(filepath.Join(dir, n))
		if err != nil {
			rejects = append(rejects, Reject{File: n, Reason: err.Error()})
			continue
		}
		ev, err := Parse(n, raw, o)
		if err != nil {
			rejects = append(rejects, Reject{File: n, Reason: err.Error()})
			continue
		}
		evs = append(evs, ev)
	}
	return NewIndex(evs, o), rejects, nil
}

// readLimited reads a regular file of at most MaxEvidenceBytes.
func readLimited(p string) ([]byte, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return nil, fmt.Errorf("unreadable: %v", err)
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st.Size() > MaxEvidenceBytes {
		return nil, fmt.Errorf("larger than %d bytes", MaxEvidenceBytes)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("unreadable: %v", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxEvidenceBytes+1))
	if err != nil {
		return nil, fmt.Errorf("unreadable: %v", err)
	}
	if len(raw) > MaxEvidenceBytes {
		return nil, fmt.Errorf("larger than %d bytes", MaxEvidenceBytes)
	}
	return raw, nil
}

func contains(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

// clip shortens a value from an untrusted file before it goes into a message.
func clip(s string) string {
	const max = 60
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "?") + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// checkText rejects (never repairs) text that could mislead a reader: invalid
// UTF-8, control characters (a newline would forge a second report line) and
// anything over max bytes.
func checkText(field, s string, max int) error {
	if len(s) > max {
		return fmt.Errorf("%s is longer than %d bytes", field, max)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func safeBaseName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, `/\:`+"\x00") && checkText("name", n, 255) == nil
}

// baseOfAny is the last element of a path written with either separator (the
// proof engine records target.dir as the prover's machine wrote it).
func baseOfAny(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	return path.Base(p)
}
