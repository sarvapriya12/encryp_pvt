package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
)

// Reader returns the bytes of a repo-relative, forward-slash path. It is how
// Match and Upgrade see the scanned repository; the core never opens files
// itself.
type Reader func(repoPath string) ([]byte, error)

// Index holds validated evidence, looked up by language and function.
type Index struct {
	opts  Options
	all   []*Evidence
	byKey map[string][]*Evidence // language + "\x00" + normalised symbol
}

// NewIndex builds an Index from already validated evidence (as returned by
// Parse). Evidence is kept in ID order so that matching is deterministic.
func NewIndex(evs []*Evidence, opts Options) *Index {
	ix := &Index{opts: opts, byKey: map[string][]*Evidence{}}
	ix.all = append(ix.all, evs...)
	sort.SliceStable(ix.all, func(i, j int) bool {
		if ix.all[i].ID != ix.all[j].ID {
			return ix.all[i].ID < ix.all[j].ID
		}
		return ix.all[i].File < ix.all[j].File
	})
	for _, e := range ix.all {
		k := e.Language + "\x00" + symbolKey(e.Language, e.Symbol)
		ix.byKey[k] = append(ix.byKey[k], e)
	}
	return ix
}

// Len is the number of usable evidence files.
func (ix *Index) Len() int {
	if ix == nil {
		return 0
	}
	return len(ix.all)
}

// Evidence returns the usable evidence in ID order.
func (ix *Index) Evidence() []*Evidence {
	if ix == nil {
		return nil
	}
	return append([]*Evidence(nil), ix.all...)
}

// Verified is the result of a successful match: everything a report needs to
// show why a finding is "verified". Scope is the evidence file's
// verified_claim, verbatim.
type Verified struct {
	EvidenceID       string
	EvidenceFile     string
	ModelID          string
	ModelVersion     string
	ModelFingerprint string
	Scope            string // verified_claim, verbatim
	SpecScope        string // spec.scope
	SchemaVersion    string
	Contract         string
	Algorithm        string // spec.algorithm
	Language         string
	Symbol           string
	Tags             []string
	GOOS             string
	GOARCH           string
	// External is true when the evidence came from a run of the proof engine
	// that this process started (verify.External), false for a file read from
	// an evidence directory.
	External bool
}

func (e *Evidence) verified() *Verified {
	return &Verified{
		EvidenceID: e.ID, EvidenceFile: e.File, ModelID: e.ModelID, ModelVersion: e.ModelVersion,
		ModelFingerprint: e.ModelFingerprint, Scope: e.Claim, SpecScope: e.SpecScope,
		SchemaVersion: e.SchemaVersion, Contract: e.Contract, Algorithm: e.Algorithm,
		Language: e.Language, Symbol: e.Symbol, Tags: append([]string(nil), e.Tags...),
		GOOS: e.GOOS, GOARCH: e.GOARCH,
	}
}

// LanguageOf maps a source path to the evidence language it can be matched
// with. C and C++ are deliberately absent: the proof engine proves LLVM IR
// text (".ll"), and a hash of a ".ll" file says nothing about the ".c" it came
// from.
func LanguageOf(file string) (string, bool) {
	switch strings.ToLower(path.Ext(file)) {
	case ".go":
		return LangGo, true
	case ".py":
		return LangPython, true
	case ".ll":
		return LangLLVMIR, true
	}
	return "", false
}

// symbolKey normalises a function name for comparison. For Go, receiver
// syntax "(*T).M" and "(T).M" and "T.M" compare equal; nothing else is folded
// (a bare "M" never matches "T.M").
func symbolKey(lang, sym string) string {
	if lang == LangGo {
		sym = strings.NewReplacer("(*", "", "(", "", ")", "").Replace(sym)
	}
	return sym
}

func hashHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Match decides whether evidence in ix justifies "verified" for f. It returns
// the verified record, or nil and the reason there is none.
//
// All of these must hold:
//
//   - f is a resolved algorithm finding with a repo-relative file and a function;
//   - the file's extension maps to an evidence language (see LanguageOf);
//   - an evidence file proved that very function (same symbol);
//   - the evidence's model algorithm is the finding's algorithm (Options.SameAlgorithm);
//   - SHA-256(src) equals the hash recorded for that file's base name, and
//     every other file the proof covered (a Go package proves all its files
//     together) is read through sib from the same directory and also hashes to
//     the recorded value. sib may be nil: evidence that covers more than one
//     file then never matches.
//
// src must be the exact bytes of f.File. The proof engine hashes the bytes
// read from disk, so no BOM or line-ending normalisation is applied.
func Match(f finding.Finding, src []byte, ix *Index, sib Reader) (*Verified, string) {
	v, _, why := match(f, src, ix, sib)
	return v, why
}

// Why a finding was not verified, from least to most informative. Upgrade
// reports the findings that had evidence nearby (kind >= missNearby).
const (
	missNone   = iota // nothing to say: no evidence for this place
	missNearby        // evidence for the function exists in another file, or cannot cover the whole proof
	missAlgo          // evidence for this file and function is for another algorithm
	missStale         // evidence for this file and function was made for different bytes
)

func match(f finding.Finding, src []byte, ix *Index, sib Reader) (*Verified, int, string) {
	if ix == nil || len(ix.all) == 0 {
		return nil, missNone, "no evidence loaded"
	}
	if f.Status != finding.StatusResolved || f.Algorithm == "" || f.IsSignal() {
		return nil, missNone, "only a resolved algorithm finding can be verified"
	}
	if f.Function == "" {
		return nil, missNone, "the finding names no function, and evidence proves a function"
	}
	if msg := cleanRel(f.File); msg != "" {
		return nil, missNone, msg
	}
	lang, ok := LanguageOf(f.File)
	if !ok {
		return nil, missNone, fmt.Sprintf("no evidence language for %q files (C and C++ are not matched to LLVM IR evidence)", strings.ToLower(path.Ext(f.File)))
	}
	cands := ix.byKey[lang+"\x00"+symbolKey(lang, f.Function)]
	if len(cands) == 0 {
		return nil, missNone, fmt.Sprintf("no evidence for %s function %s", lang, f.Function)
	}
	base := path.Base(f.File)
	dir := path.Dir(f.File)
	got := hashHex(src)

	// Reasons are ranked so the report says the most useful thing: a source
	// that changed since the proof beats a wrong algorithm beats the rest.
	best, rank := "", missNone
	note := func(r int, s string) {
		if r > rank || best == "" {
			best, rank = s, r
		}
	}
	for _, e := range cands {
		var self *FileHash
		for i := range e.FileHashes {
			if e.FileHashes[i].Name == base {
				self = &e.FileHashes[i]
			}
		}
		switch {
		case self == nil:
			note(missNearby, fmt.Sprintf("evidence %s proves %s in a different file (it hashed %s)", e.ID, e.Symbol, fileNames(e)))
			continue
		case self.SHA256 != got:
			note(missStale, fmt.Sprintf("source changed since the proof: %s is sha256 %s now, evidence %s was made for %s", f.File, got, e.ID, self.SHA256))
			continue
		}
		if !ix.opts.sameAlgorithm(f.Algorithm, e.Algorithm) {
			note(missAlgo, fmt.Sprintf("evidence %s proves model %s (%s), the finding says %s", e.ID, e.ModelID, e.Algorithm, f.Algorithm))
			continue
		}
		if why, stale := siblingsMatch(e, base, dir, sib); why != "" {
			k := missNearby
			if stale {
				k = missStale
			}
			note(k, fmt.Sprintf("evidence %s: %s", e.ID, why))
			continue
		}
		return e.verified(), 0, ""
	}
	return nil, rank, best
}

func fileNames(e *Evidence) string {
	var n []string
	for _, h := range e.FileHashes {
		n = append(n, h.Name)
	}
	return strings.Join(n, ", ")
}

// siblingsMatch checks every file of the proof other than the scanned one.
func siblingsMatch(e *Evidence, base, dir string, sib Reader) (why string, stale bool) {
	for _, h := range e.FileHashes {
		if h.Name == base {
			continue
		}
		if sib == nil {
			return fmt.Sprintf("the proof covers %s too and no way to read it was given", h.Name), false
		}
		b, err := sib(path.Join(dir, h.Name))
		if err != nil {
			return fmt.Sprintf("the proof covers %s and it cannot be read (%v)", h.Name, err), false
		}
		if hashHex(b) != h.SHA256 {
			return fmt.Sprintf("source changed since the proof: sibling file %s differs from the proved version", h.Name), true
		}
	}
	return "", false
}

// cleanRel returns "" for a clean repo-relative slash path, else a reason.
func cleanRel(p string) string {
	switch {
	case p == "":
		return "the finding has no file"
	case strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':') || strings.Contains(p, `\`):
		return "the finding's file is not a repo-relative slash path"
	case path.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../"):
		return "the finding's file is not a clean relative path"
	}
	return ""
}
