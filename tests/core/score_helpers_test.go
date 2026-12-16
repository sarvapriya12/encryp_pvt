package core_test

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/score"
)

// scoreUpdate rewrites the golden report files: go test ./tests/core -run Score -update-score
var scoreUpdate = flag.Bool("update-score", false, "rewrite golden score reports")

const scoreTestdata = "testdata/score"

// scoreAliasResolver is a test resolver that does not depend on the
// knowledge-base seed data: whole-name equality after Normalize, plus the one
// alias pair the golden files need.
func scoreAliasResolver() score.FamilyResolver {
	return score.FuncResolver(func(name string) string {
		if name == "" {
			return ""
		}
		n := knowledge.Normalize(name)
		if n == "sha2-256" || n == "sha256" {
			n = "sha-256"
		}
		return "t:" + n
	})
}

func scoreMiniTruth(t *testing.T) *score.Truth {
	t.Helper()
	tr, err := score.LoadTruth(os.DirFS(filepath.Join(scoreTestdata, "corpus")))
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func scoreReadFindings(t *testing.T, name string) *finding.Document {
	t.Helper()
	f, err := os.Open(filepath.Join(scoreTestdata, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	d, err := finding.Decode(f)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return d
}

// scoreRealCorpus returns the real test corpus, or skips when it is not on
// this machine. Set ENCRYP_TEST_REPOS to point elsewhere.
func scoreCorpusDir() string {
	dir := os.Getenv("ENCRYP_TEST_REPOS")
	if dir == "" {
		for _, candidate := range []string{
			filepath.Join("..", "..", "_workspace", "test_repos"),
			filepath.Join("..", "..", "..", "_workspace", "test_repos"),
		} {
			if _, err := os.Stat(filepath.Join(candidate, "python", "ground_truth.jsonl")); err == nil {
				dir = candidate
				break
			}
		}
	}
	return dir
}

func scoreRealCorpus(t *testing.T) *score.Truth {
	t.Helper()
	dir := scoreCorpusDir()
	if _, err := os.Stat(filepath.Join(dir, "README.md")); err != nil {
		t.Skipf("test corpus not found at %s (set ENCRYP_TEST_REPOS)", dir)
	}
	tr, err := score.LoadTruth(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// scoreSynth builds the findings a perfect scanner would emit for tr: one
// resolved finding per answerable case with every labelled field, one unknown
// per abstention case, nothing on TN lines.
func scoreSynth(tr *score.Truth) *finding.Document {
	d := &finding.Document{Schema: finding.SchemaVersion}
	for _, c := range tr.Cases {
		f := finding.Finding{
			Rule: "synth.truth", File: c.Path, Line: c.Line, Function: c.Function,
			Algorithm: c.Expected.Algorithm, Mode: c.Expected.Mode, KeyBits: c.Expected.KeyBits,
			Curve: c.Expected.Curve, Hash: c.Expected.Hash, Padding: c.Expected.Padding,
			Primitive: c.Expected.Primitive, Evidence: c.Expected.Evidence,
			Flags: c.ExpectFlags, Context: c.Context, Status: finding.StatusResolved,
		}
		switch {
		case c.Label == score.LabelTN:
			continue
		case c.Label == score.LabelUNK || !c.Resolvable:
			f.Status, f.Algorithm, f.Mode, f.KeyBits, f.Curve, f.Hash, f.Padding = finding.StatusUnknown, "", "", 0, "", "", ""
			f.Detail = "not statically known"
		}
		d.Findings = append(d.Findings, f)
	}
	return d
}

func scoreMust(t *testing.T, tr *score.Truth, d *finding.Document, opt score.Options) *score.Report {
	t.Helper()
	r, err := score.Score(tr, d, opt)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func scoreVal(p *float64) float64 {
	if p == nil {
		return -1
	}
	return *p
}
