package core_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"encrypinv/internal/core/score"
)

// Golden tests: four synthetic findings files scored against a small
// hand-written corpus. The JSON reports are compared byte for byte; the
// assertions below them state the expected numbers in plain terms so a
// regenerated golden file cannot hide a scoring bug.
func TestScoreGolden(t *testing.T) {
	tr := scoreMiniTruth(t)
	for _, name := range []string{"perfect", "empty", "noisy", "nearmiss"} {
		t.Run(name, func(t *testing.T) {
			rep := scoreMust(t, tr, scoreReadFindings(t, name+".findings.json"), score.Options{Resolver: scoreAliasResolver()})
			var buf bytes.Buffer
			if err := rep.WriteJSON(&buf); err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join(scoreTestdata, name+".report.golden.json")
			if *scoreUpdate {
				if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), buf.Bytes()) {
				t.Fatalf("report differs from %s (run with -update-score after checking the change)\n%s", golden, buf.String())
			}
		})
	}
}

func TestScoreGoldenPerfect(t *testing.T) {
	rep := scoreMust(t, scoreMiniTruth(t), scoreReadFindings(t, "perfect.findings.json"), score.Options{Resolver: scoreAliasResolver()})
	if rep.Overall.TP != 8 || rep.Overall.FP != 0 || rep.Overall.FN != 0 {
		t.Fatalf("overall %+v", rep.Overall)
	}
	for _, g := range append(append([]score.Group{rep.Overall}, rep.ByLanguage...), rep.ByCategory...) {
		if g.FP != 0 || g.FN != 0 {
			t.Errorf("%s: %+v", g.Name, g)
		}
		if g.Precision != nil && *g.Precision != 1 || g.Recall != nil && *g.Recall != 1 {
			t.Errorf("%s: precision/recall not 1: %+v", g.Name, g)
		}
	}
	for _, f := range rep.FieldAccuracy {
		if f.Accuracy == nil || *f.Accuracy != 1 {
			t.Errorf("field %s accuracy %v", f.Name, f.Accuracy)
		}
	}
	if rep.Unknown.Cases != 1 || rep.Unknown.Abstained != 1 || scoreVal(rep.Unknown.CorrectAbstentionRate) != 1 {
		t.Errorf("unknown %+v", rep.Unknown)
	}
	if rep.TN.CasesHit != 0 || scoreVal(rep.TN.FalsePositiveRate) != 0 {
		t.Errorf("tn %+v", rep.TN)
	}
	if scoreVal(rep.Coverage.Coverage) != 1 || scoreVal(rep.Coverage.RecallOnResolved) != 1 {
		t.Errorf("coverage %+v", rep.Coverage)
	}
	if !rep.Headline || rep.LineTolerance != 0 {
		t.Errorf("default must be strict: %+v", rep)
	}
}

func TestScoreGoldenEmpty(t *testing.T) {
	rep := scoreMust(t, scoreMiniTruth(t), scoreReadFindings(t, "empty.findings.json"), score.Options{Resolver: scoreAliasResolver()})
	if rep.Overall.TP != 0 || rep.Overall.FP != 0 || rep.Overall.FN != 8 {
		t.Fatalf("overall %+v", rep.Overall)
	}
	if scoreVal(rep.Overall.Recall) != 0 || scoreVal(rep.Overall.F1) != 0 {
		t.Errorf("recall/F1 must be 0: %+v", rep.Overall)
	}
	if rep.Overall.Precision != nil {
		t.Errorf("precision with no findings is undefined (null), got %v", *rep.Overall.Precision)
	}
	if rep.Unknown.Missed != 1 || rep.Unknown.Abstained != 0 {
		t.Errorf("silence on an UNK case is not an abstention: %+v", rep.Unknown)
	}
	var buf bytes.Buffer
	if err := rep.WriteText(&buf, true); err != nil {
		t.Fatal(err)
	}
}

func TestScoreGoldenNoisy(t *testing.T) {
	rep := scoreMust(t, scoreMiniTruth(t), scoreReadFindings(t, "noisy.findings.json"), score.Options{Resolver: scoreAliasResolver()})
	// 8 correct findings, then 5 false positives: a guess on the UNK line, two
	// findings on TN lines, one unlabelled, one duplicate. The finding in
	// beta/cases.json is corpus metadata and is ignored, not scored.
	if rep.Overall.TP != 8 || rep.Overall.FP != 5 || rep.Overall.FN != 0 {
		t.Fatalf("overall %+v", rep.Overall)
	}
	reasons := map[string]int{}
	for _, fp := range rep.FalsePos {
		reasons[fp.Reason]++
	}
	want := map[string]int{score.ReasonGuessedUNK: 1, score.ReasonOnTN: 2, score.ReasonUnlabelled: 1, score.ReasonDuplicate: 1}
	for k, v := range want {
		if reasons[k] != v {
			t.Errorf("reason %s: %d, want %d (all %v)", k, reasons[k], v, reasons)
		}
	}
	if rep.Findings.IgnoredMetadata != 1 || rep.Findings.Total != 14 || rep.Findings.Scored != 13 {
		t.Errorf("findings summary %+v", rep.Findings)
	}
	if rep.TN.Cases != 3 || rep.TN.CasesHit != 2 || rep.TN.FalsePositives != 2 {
		t.Errorf("tn %+v", rep.TN)
	}
	// A finding on a TN line is a false positive in that TN case's category.
	cat := map[string]int{}
	for _, g := range rep.ByCategory {
		cat[g.Name] = g.FP
	}
	if cat["comment-only"] != 1 || cat["signal"] != 1 || cat["config-driven"] != 1 || cat["(unlabelled)"] != 1 || cat["direct"] != 1 {
		t.Errorf("FP by category %v", cat)
	}
	if rep.Unknown.Guessed != 1 || rep.Unknown.Abstained != 0 {
		t.Errorf("unknown %+v", rep.Unknown)
	}
}

func TestScoreGoldenNearMiss(t *testing.T) {
	rep := scoreMust(t, scoreMiniTruth(t), scoreReadFindings(t, "nearmiss.findings.json"), score.Options{Resolver: scoreAliasResolver()})
	// SHA-512/256 reported as SHA-256 is wrong: one FN, one FP, in near-miss.
	if rep.Overall.TP != 7 || rep.Overall.FP != 1 || rep.Overall.FN != 1 {
		t.Fatalf("overall %+v", rep.Overall)
	}
	if len(rep.Missed) != 1 || rep.Missed[0].ID != "a-sha512-256" || rep.Missed[0].Outcome != score.OutWrong {
		t.Fatalf("missed %+v", rep.Missed)
	}
	if len(rep.FalsePos) != 1 || rep.FalsePos[0].Case != "a-sha512-256" || rep.FalsePos[0].Reason != score.ReasonWrong {
		t.Fatalf("false positives %+v", rep.FalsePos)
	}
	for _, g := range rep.ByCategory {
		if g.Name == "near-miss" && (g.TP != 0 || g.FP != 1 || g.FN != 1) {
			t.Errorf("near-miss group %+v", g)
		}
	}
	// Lenient mode does not rescue a wrong family.
	len3 := scoreMust(t, scoreMiniTruth(t), scoreReadFindings(t, "nearmiss.findings.json"), score.Options{Resolver: scoreAliasResolver(), LineTolerance: 3})
	if len3.Overall.TP != 7 || len3.Headline {
		t.Errorf("lenient %+v headline %v", len3.Overall, len3.Headline)
	}
}
