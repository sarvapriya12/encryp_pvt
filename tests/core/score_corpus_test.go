package core_test

import (
	"bytes"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/score"
)

// scoreRoundTrip pushes a document through Encode and Decode so the synthetic
// files are known to be valid under the schema, not just accepted by the scorer.
func scoreRoundTrip(t *testing.T, d *finding.Document) *finding.Document {
	t.Helper()
	var buf bytes.Buffer
	if err := finding.Encode(&buf, *d); err != nil {
		t.Fatal(err)
	}
	out, err := finding.Decode(&buf)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The four golden shapes again, on the real 208-case corpus. Skipped when the
// corpus is not on this machine.
func TestScoreRealCorpusPerfect(t *testing.T) {
	tr := scoreRealCorpus(t)
	d := scoreRoundTrip(t, scoreSynth(tr))
	for _, tol := range []int{0, 3} {
		rep := scoreMust(t, tr, d, score.Options{LineTolerance: tol})
		if rep.Overall.FP != 0 || rep.Overall.FN != 0 || rep.Overall.TP == 0 {
			t.Fatalf("tolerance %d overall %+v", tol, rep.Overall)
		}
		for _, grp := range [][]score.Group{{rep.Overall}, rep.ByLanguage, rep.ByCategory, rep.ByPrimitive} {
			for _, g := range grp {
				if g.FP != 0 || g.FN != 0 {
					t.Errorf("tolerance %d group %s: %+v", tol, g.Name, g)
				}
				if g.Precision != nil && *g.Precision != 1 || g.Recall != nil && *g.Recall != 1 || g.F1 != nil && *g.F1 != 1 {
					t.Errorf("tolerance %d group %s not perfect: %+v", tol, g.Name, g)
				}
			}
		}
		for _, f := range rep.FieldAccuracy {
			if f.Accuracy == nil || *f.Accuracy != 1 {
				t.Errorf("field %s: %+v", f.Name, f)
			}
		}
		if rep.Unknown.Cases != rep.Unknown.Abstained || rep.TN.CasesHit != 0 || scoreVal(rep.Coverage.Coverage) != 1 {
			t.Errorf("unknown %+v tn %+v coverage %+v", rep.Unknown, rep.TN, rep.Coverage)
		}
		if len(rep.ByLanguage) != len(tr.Languages) {
			t.Errorf("%d language groups for %d directories", len(rep.ByLanguage), len(tr.Languages))
		}
	}
}

func TestScoreRealCorpusEmpty(t *testing.T) {
	tr := scoreRealCorpus(t)
	rep := scoreMust(t, tr, &finding.Document{Schema: finding.SchemaVersion}, score.Options{})
	if rep.Overall.TP != 0 || rep.Overall.FP != 0 || rep.Overall.FN != rep.Truth.TP {
		t.Fatalf("%+v", rep.Overall)
	}
	if scoreVal(rep.Overall.Recall) != 0 || rep.Overall.Precision != nil {
		t.Errorf("%+v", rep.Overall)
	}
	for _, g := range rep.ByLanguage {
		if scoreVal(g.Recall) != 0 {
			t.Errorf("%s recall %v", g.Name, g.Recall)
		}
	}
	if rep.Unknown.Missed != rep.Unknown.Cases {
		t.Errorf("%+v", rep.Unknown)
	}
	var buf bytes.Buffer
	if err := rep.WriteText(&buf, true); err != nil {
		t.Fatal(err)
	}
}

func TestScoreRealCorpusNoisy(t *testing.T) {
	tr := scoreRealCorpus(t)
	d := scoreSynth(tr)
	tn, extra := 0, 0
	for _, c := range tr.Cases {
		switch {
		case c.Label == score.LabelTN:
			d.Findings = append(d.Findings, finding.Finding{Rule: "noisy.tn", File: c.Path, Line: c.Line, Algorithm: "MD5", Status: finding.StatusResolved})
			tn++
		case c.Label == score.LabelUNK:
			for i := range d.Findings {
				if d.Findings[i].File == c.Path && d.Findings[i].Line == c.Line {
					d.Findings[i].Status, d.Findings[i].Algorithm, d.Findings[i].Detail = finding.StatusResolved, "SHA-256", ""
					extra++
				}
			}
		}
	}
	d.Findings = append(d.Findings, finding.Finding{Rule: "noisy.stray", File: tr.Cases[0].Path, Line: 9999, Algorithm: "MD5", Status: finding.StatusResolved})
	rep := scoreMust(t, tr, scoreRoundTrip(t, d), score.Options{})
	wantFP := tn + extra + 1
	if rep.Overall.FP != wantFP || rep.Overall.FN != 0 || rep.Overall.TP != rep.Truth.TP {
		t.Fatalf("overall %+v, want FP %d", rep.Overall, wantFP)
	}
	if rep.TN.CasesHit != tn || scoreVal(rep.TN.FalsePositiveRate) != 1 {
		t.Errorf("tn %+v", rep.TN)
	}
	if rep.Unknown.Guessed != extra {
		t.Errorf("unknown %+v", rep.Unknown)
	}
	if scoreVal(rep.Overall.Recall) != 1 || scoreVal(rep.Overall.Precision) >= 1 {
		t.Errorf("%+v", rep.Overall)
	}
}

func TestScoreRealCorpusNearMiss(t *testing.T) {
	tr := scoreRealCorpus(t)
	d := scoreSynth(tr)
	byKey := map[string]score.Case{}
	for _, c := range tr.Cases {
		byKey[c.Path+"|"+itoa(c.Line)] = c
	}
	n := 0
	for i := range d.Findings {
		c := byKey[d.Findings[i].File+"|"+itoa(d.Findings[i].Line)]
		if c.Category == "near-miss" {
			d.Findings[i].Algorithm = "SHA-256" // SHA-512/256 and SHA3-256 are not SHA-256
			n++
		}
	}
	if n < 6 {
		t.Fatalf("expected at least 6 near-miss cases, found %d", n)
	}
	rep := scoreMust(t, tr, d, score.Options{})
	if rep.Overall.FP != n || rep.Overall.FN != n || rep.Overall.TP != rep.Truth.TP-n {
		t.Fatalf("overall %+v, near-miss cases %d", rep.Overall, n)
	}
	for _, g := range rep.ByCategory {
		if g.Name == "near-miss" && (g.TP != 0 || g.FP != n || g.FN != n) {
			t.Errorf("near-miss group %+v", g)
		}
	}
}
