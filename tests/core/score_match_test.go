package core_test

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
	"testing/fstest"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/score"
)

func scoreRow(id, file string, line int, label, category string, expected string, resolvable bool) string {
	res := "true"
	if !resolvable {
		res = "false"
	}
	return `{"id":"` + id + `","language":"x","file":"` + file + `","line":` + itoa(line) + `,"function":null,"category":"` + category +
		`","label":"` + label + `","expected":` + expected + `,"expect_flags":[],"context":"security","resolvable":` + res + `,"twin_of":null,"notes":""}`
}

func itoa(n int) string {
	var b bytes.Buffer
	if n == 0 {
		return "0"
	}
	for d := n; d > 0; d /= 10 {
		b.WriteByte(byte('0' + d%10))
	}
	s := b.Bytes()
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
	return string(s)
}

func scoreInline(t *testing.T, rows ...string) *score.Truth {
	t.Helper()
	fsys := fstest.MapFS{"x/ground_truth.jsonl": {Data: []byte(strings.Join(rows, "\n") + "\n")}}
	tr, err := score.LoadTruth(fsys)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func scoreDoc(fs ...finding.Finding) *finding.Document {
	return &finding.Document{Schema: finding.SchemaVersion, Findings: fs}
}

func sf(line int, alg, status string) finding.Finding {
	return finding.Finding{Rule: "t", File: "x/a.py", Line: line, Algorithm: alg, Status: status}
}

func TestScoreLineTolerance(t *testing.T) {
	tr := scoreInline(t, scoreRow("c1", "a.py", 10, "TP", "direct", `{"algorithm":"MD5"}`, true))
	d := scoreDoc(sf(12, "MD5", "resolved"))
	strict := scoreMust(t, tr, d, score.Options{})
	if strict.Overall.TP != 0 || strict.Overall.FP != 1 || strict.Overall.FN != 1 {
		t.Errorf("strict (tolerance 0) must not match a finding two lines off: %+v", strict.Overall)
	}
	lenient := scoreMust(t, tr, d, score.Options{LineTolerance: 3})
	if lenient.Overall.TP != 1 || lenient.Overall.FP != 0 {
		t.Errorf("lenient: %+v", lenient.Overall)
	}
	far := scoreMust(t, tr, scoreDoc(sf(14, "MD5", "resolved")), score.Options{LineTolerance: 3})
	if far.Overall.TP != 0 {
		t.Errorf("4 lines off must not match at tolerance 3: %+v", far.Overall)
	}
}

func TestScoreOneToOne(t *testing.T) {
	tr := scoreInline(t,
		scoreRow("c1", "a.py", 10, "TP", "direct", `{"algorithm":"MD5"}`, true),
		scoreRow("c2", "a.py", 11, "TP", "direct", `{"algorithm":"MD5"}`, true))
	// Two findings, two labels one line apart: lenient mode must pair them
	// nearest-first and one-to-one, not let one finding satisfy both labels.
	r := scoreMust(t, tr, scoreDoc(sf(10, "MD5", "resolved"), sf(11, "MD5", "resolved")), score.Options{LineTolerance: 3})
	if r.Overall.TP != 2 || r.Overall.FP != 0 {
		t.Fatalf("%+v", r.Overall)
	}
	one := scoreMust(t, tr, scoreDoc(sf(10, "MD5", "resolved")), score.Options{LineTolerance: 3})
	if one.Overall.TP != 1 || one.Overall.FN != 1 {
		t.Fatalf("one finding must match at most one label: %+v", one.Overall)
	}
	// A second finding on an already matched label is a duplicate false positive.
	dup := scoreMust(t, tr, scoreDoc(sf(10, "MD5", "resolved"), sf(10, "MD5", "resolved")), score.Options{})
	if dup.Overall.TP != 1 || dup.Overall.FP != 1 || dup.FalsePos[0].Reason != score.ReasonDuplicate {
		t.Fatalf("%+v %+v", dup.Overall, dup.FalsePos)
	}
}

func TestScoreSameLinePair(t *testing.T) {
	tr := scoreInline(t,
		scoreRow("c1", "a.py", 5, "TP", "direct", `{"algorithm":"SHA-1"}`, true),
		scoreRow("c2", "a.py", 5, "TP", "direct", `{"algorithm":"RSA"}`, true))
	r := scoreMust(t, tr, scoreDoc(sf(5, "RSA", "resolved"), sf(5, "SHA-1", "resolved")), score.Options{})
	if r.Overall.TP != 2 || r.Overall.FP != 0 || r.Overall.FN != 0 {
		t.Fatalf("%+v", r.Overall)
	}
	half := scoreMust(t, tr, scoreDoc(sf(5, "RSA", "resolved")), score.Options{})
	if half.Overall.TP != 1 || half.Overall.FN != 1 {
		t.Fatalf("%+v", half.Overall)
	}
}

func TestScoreFamilyIsInjected(t *testing.T) {
	tr := scoreInline(t, scoreRow("c1", "a.py", 3, "TP", "direct", `{"algorithm":"SHA-256"}`, true))
	d := scoreDoc(sf(3, "SHA2-256", "resolved"))
	if r := scoreMust(t, tr, d, score.Options{}); r.Overall.TP != 0 {
		t.Errorf("NameResolver knows no aliases: %+v", r.Overall)
	}
	if r := scoreMust(t, tr, d, score.Options{Resolver: scoreAliasResolver()}); r.Overall.TP != 1 {
		t.Errorf("injected resolver must be used: %+v", r.Overall)
	}
}

// The default resolver uses the knowledge base. The scoring tests above inject
// their own resolver; only this test touches the embedded data, and only for
// the names the plan requires (SHA-256 and SHA2-256 agree, SHA-512/256 differs).
func TestScoreKBResolver(t *testing.T) {
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	r := score.KBResolver{KB: kb}
	if r.Family("SHA-256") != r.Family("sha2-256") || r.Family("SHA-256") != r.Family("SHA256") {
		t.Error("SHA-256 spellings must agree")
	}
	if r.Family("SHA-512/256") == r.Family("SHA-256") || r.Family("SHA512-256") == r.Family("SHA-256") {
		t.Error("SHA-512/256 must not equal SHA-256")
	}
	if r.Family("SHA-2256") == r.Family("SHA-256") {
		t.Error("a nonsense name must not collide with SHA-256")
	}
	if r.Family("Mystery-Cipher") != r.Family("mystery_cipher") || r.Family("Mystery-Cipher") == "" {
		t.Error("unresolved names fall back to whole normalised names")
	}
	if r.Family("") != "" {
		t.Error("empty name has the empty family")
	}
}

func TestScoreAbstention(t *testing.T) {
	tr := scoreInline(t,
		scoreRow("u1", "a.py", 3, "UNK", "config-driven", `{"primitive":"hash"}`, false),
		scoreRow("u2", "a.py", 6, "UNK", "config-driven", `{"primitive":"hash"}`, false),
		scoreRow("u3", "a.py", 9, "UNK", "config-driven", `{"primitive":"hash"}`, false),
		scoreRow("u4", "a.py", 12, "UNK", "config-driven", `{"primitive":"hash"}`, false),
		scoreRow("t1", "a.py", 20, "TP", "direct", `{"algorithm":"MD5"}`, true))
	amb := sf(9, "", "ambiguous")
	amb.Candidates = []finding.Candidate{{Algorithm: "MD5"}, {Algorithm: "SHA-1"}}
	r := scoreMust(t, tr, scoreDoc(
		sf(3, "", "unknown"),     // u1: correct abstention
		sf(6, "MD5", "resolved"), // u2: guess
		amb,                      // u3: ambiguous
		sf(20, "", "unknown")),   // t1: unknown on an answerable case
		score.Options{})
	u := r.Unknown
	if u.Cases != 4 || u.Abstained != 1 || u.Guessed != 1 || u.Ambiguous != 1 || u.Missed != 1 {
		t.Errorf("unknown stats %+v", u)
	}
	// An unknown on a resolvable case is a miss, not a false positive; a guess is a false positive.
	if r.Overall.TP != 0 || r.Overall.FN != 1 || r.Overall.FP != 1 {
		t.Errorf("overall %+v", r.Overall)
	}
	if r.Outcomes.Abstained != 1 {
		t.Errorf("outcomes %+v", r.Outcomes)
	}
	// An unknown that sits on a label is never a false positive; one that sits on nothing is.
	stray := scoreMust(t, tr, scoreDoc(sf(40, "", "unknown")), score.Options{})
	if stray.Overall.FP != 1 || stray.FalsePos[0].Reason != score.ReasonUnlabelled {
		t.Errorf("%+v", stray.FalsePos)
	}
}

func TestScoreAmbiguousIsNotATruePositive(t *testing.T) {
	tr := scoreInline(t, scoreRow("t1", "a.py", 20, "TP", "direct", `{"algorithm":"MD5"}`, true))
	good := sf(20, "", "ambiguous")
	good.Candidates = []finding.Candidate{{Algorithm: "MD5"}, {Algorithm: "SHA-1"}}
	r := scoreMust(t, tr, scoreDoc(good), score.Options{})
	if r.Overall.TP != 0 || r.Overall.FN != 1 || r.Overall.FP != 0 || r.Outcomes.Ambiguous != 1 {
		t.Errorf("%+v %+v", r.Overall, r.Outcomes)
	}
	bad := sf(20, "", "ambiguous")
	bad.Candidates = []finding.Candidate{{Algorithm: "SHA-256"}, {Algorithm: "SHA-1"}}
	r = scoreMust(t, tr, scoreDoc(bad), score.Options{})
	if r.Overall.FP != 1 || r.Outcomes.Wrong != 1 {
		t.Errorf("%+v %+v", r.Overall, r.Outcomes)
	}
	if r.Coverage.ResolvedAnswers != 0 {
		t.Errorf("an ambiguous answer is not a resolved answer: %+v", r.Coverage)
	}
}

func TestScoreCoverage(t *testing.T) {
	tr := scoreInline(t,
		scoreRow("t1", "a.py", 1, "TP", "direct", `{"algorithm":"MD5"}`, true),
		scoreRow("t2", "a.py", 2, "TP", "direct", `{"algorithm":"MD5"}`, true),
		scoreRow("t3", "a.py", 3, "TP", "direct", `{"algorithm":"MD5"}`, true),
		scoreRow("t4", "a.py", 4, "TP", "direct", `{"algorithm":"MD5"}`, true))
	r := scoreMust(t, tr, scoreDoc(sf(1, "MD5", "resolved"), sf(2, "SHA-1", "resolved"), sf(3, "", "unknown")), score.Options{})
	c := r.Coverage
	if c.AnswerableCases != 4 || c.ResolvedAnswers != 2 || scoreVal(c.Coverage) != 0.5 || scoreVal(c.RecallOnResolved) != 0.5 {
		t.Errorf("%+v", c)
	}
	if r.Overall.TP != 1 || r.Overall.FP != 1 || r.Overall.FN != 3 {
		t.Errorf("%+v", r.Overall)
	}
}

func TestScoreTNFalsePositiveRate(t *testing.T) {
	tr := scoreInline(t,
		scoreRow("n1", "a.py", 1, "TN", "comment-only", `{}`, true),
		scoreRow("n2", "a.py", 2, "TN", "comment-only", `{}`, true),
		scoreRow("n3", "a.py", 3, "TN", "near-miss", `{}`, true),
		scoreRow("n4", "a.py", 4, "TN", "near-miss", `{}`, true))
	// Two findings on one TN line count once in the rate, twice as findings.
	r := scoreMust(t, tr, scoreDoc(sf(1, "MD5", "resolved"), sf(1, "SHA-1", "resolved"), sf(3, "", "unknown")), score.Options{})
	if r.TN.Cases != 4 || r.TN.CasesHit != 2 || r.TN.FalsePositives != 3 || scoreVal(r.TN.FalsePositiveRate) != 0.5 {
		t.Errorf("%+v", r.TN)
	}
	if r.Overall.FP != 3 {
		t.Errorf("%+v", r.Overall)
	}
}

func TestScoreFieldAccuracy(t *testing.T) {
	tr := scoreInline(t, scoreRow("t1", "a.py", 1, "TP", "direct",
		`{"algorithm":"AES","mode":"ECB","key_bits":128,"curve":"P-256","hash":"SHA-256","primitive":"block-cipher","evidence":"called"}`, true))
	f := sf(1, "AES", "resolved")
	f.Mode, f.KeyBits, f.Curve, f.Hash, f.Primitive, f.Evidence = "cbc", 128, "P-384", "SHA-256", "block-cipher", "mentioned"
	r := scoreMust(t, tr, scoreDoc(f), score.Options{})
	got := map[string]int{}
	for _, fa := range r.FieldAccuracy {
		got[fa.Name] = fa.Correct
		if fa.Total != 1 {
			t.Errorf("%s total %d", fa.Name, fa.Total)
		}
	}
	want := map[string]int{"mode": 0, "key_bits": 1, "curve": 0, "hash": 1, "primitive": 1, "evidence": 0, "context": 0, "flags": 1}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("field %s correct=%d want %d (%v)", k, got[k], v, got)
		}
	}
	if _, ok := got["padding"]; ok {
		t.Error("padding is not stated by the label, so it must not be scored")
	}
}

func TestScoreIgnoredAndOutside(t *testing.T) {
	tr := scoreInline(t, scoreRow("t1", "a.py", 1, "TP", "direct", `{"algorithm":"MD5"}`, true))
	meta := sf(1, "MD5", "resolved")
	meta.File = "x/ground_truth.jsonl"
	ok := sf(1, "MD5", "resolved")
	outside := sf(1, "MD5", "resolved")
	outside.File = "elsewhere/a.py"
	r := scoreMust(t, tr, scoreDoc(meta, ok, outside), score.Options{})
	if r.Findings.IgnoredMetadata != 1 || r.Findings.IgnoredOutside != 1 || r.Findings.Scored != 1 || r.Overall.FP != 0 {
		t.Errorf("%+v %+v", r.Findings, r.Overall)
	}
	if _, err := score.Score(tr, scoreDoc(outside), score.Options{}); err == nil || !strings.Contains(err.Error(), "relative to the --truth") {
		t.Errorf("findings that are all outside the corpus must be an error, got %v", err)
	}
}

func TestScoreDeterministic(t *testing.T) {
	tr := scoreMiniTruth(t)
	base := scoreReadFindings(t, "noisy.findings.json")
	var first string
	for i := 0; i < 5; i++ {
		d := &finding.Document{Schema: base.Schema, Findings: append([]finding.Finding{}, base.Findings...)}
		rng := rand.New(rand.NewSource(int64(i)))
		rng.Shuffle(len(d.Findings), func(a, b int) { d.Findings[a], d.Findings[b] = d.Findings[b], d.Findings[a] })
		rep := scoreMust(t, tr, d, score.Options{Resolver: scoreAliasResolver(), Bootstrap: 50, Seed: 7})
		var buf bytes.Buffer
		if err := rep.WriteJSON(&buf); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = buf.String()
		} else if buf.String() != first {
			t.Fatalf("run %d differs after shuffling the findings", i)
		}
	}
}

func TestScoreBootstrap(t *testing.T) {
	tr := scoreMiniTruth(t)
	d := scoreReadFindings(t, "noisy.findings.json")
	a := scoreMust(t, tr, d, score.Options{Resolver: scoreAliasResolver(), Bootstrap: 200, Seed: 3})
	b := scoreMust(t, tr, d, score.Options{Resolver: scoreAliasResolver(), Bootstrap: 200, Seed: 3})
	if a.Bootstrap == nil || a.Bootstrap.Resamples != 200 {
		t.Fatalf("%+v", a.Bootstrap)
	}
	if *a.Bootstrap.Precision.Low != *b.Bootstrap.Precision.Low || *a.Bootstrap.F1.High != *b.Bootstrap.F1.High {
		t.Error("the same seed must give the same intervals")
	}
	p := a.Bootstrap.Precision
	if *p.Low > *p.High || *p.Low < 0 || *p.High > 1 {
		t.Errorf("interval %v %v", *p.Low, *p.High)
	}
	if off := scoreMust(t, tr, d, score.Options{Resolver: scoreAliasResolver()}); off.Bootstrap != nil {
		t.Error("bootstrap is off by default")
	}
	if _, err := score.Score(tr, d, score.Options{Bootstrap: -1}); err == nil {
		t.Error("negative bootstrap must be refused")
	}
}

func TestScoreTextReport(t *testing.T) {
	rep := scoreMust(t, scoreMiniTruth(t), scoreReadFindings(t, "noisy.findings.json"), score.Options{Resolver: scoreAliasResolver()})
	var buf bytes.Buffer
	if err := rep.WriteText(&buf, true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"strict mode", "headline", "By language", "By category", "By primitive", "Field accuracy", "Coverage:", "False positives (5)", "on-tn-line"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report lacks %q\n%s", want, out)
		}
	}
	if strings.Contains(out, `\`) || strings.Contains(out, "testdata") {
		t.Errorf("report must hold no filesystem paths:\n%s", out)
	}
	lenient := scoreMust(t, scoreMiniTruth(t), scoreReadFindings(t, "noisy.findings.json"), score.Options{Resolver: scoreAliasResolver(), LineTolerance: 3})
	buf.Reset()
	_ = lenient.WriteText(&buf, false)
	if !strings.Contains(buf.String(), "NOT the headline") {
		t.Errorf("lenient report must say it is not the headline:\n%s", buf.String())
	}
}
