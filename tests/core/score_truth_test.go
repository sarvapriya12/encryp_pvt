package core_test

import (
	"strings"
	"testing"
	"testing/fstest"

	"encrypinv/internal/core/score"
)

func scoreLoadErr(t *testing.T, rows ...string) error {
	t.Helper()
	_, err := score.LoadTruth(fstest.MapFS{"x/ground_truth.jsonl": {Data: []byte(strings.Join(rows, "\n") + "\n")}})
	return err
}

func TestScoreLoadTruthRefusals(t *testing.T) {
	good := scoreRow("c1", "a.py", 1, "TP", "direct", `{"algorithm":"MD5"}`, true)
	if err := scoreLoadErr(t, good); err != nil {
		t.Fatalf("a valid row was refused: %v", err)
	}
	cases := []struct{ name, row, want string }{
		{"unknown label", scoreRow("c1", "a.py", 1, "MAYBE", "direct", `{}`, true), "unknown label"},
		{"unknown category", scoreRow("c1", "a.py", 1, "TP", "weird", `{"algorithm":"MD5"}`, true), "unknown category"},
		{"bad line", scoreRow("c1", "a.py", 0, "TP", "direct", `{"algorithm":"MD5"}`, true), "line must be"},
		{"absolute path", scoreRow("c1", "/a.py", 1, "TP", "direct", `{"algorithm":"MD5"}`, true), "clean relative path"},
		{"backslash path", scoreRow("c1", `a\\b.py`, 1, "TP", "direct", `{"algorithm":"MD5"}`, true), "clean relative path"},
		{"UNK that is resolvable", scoreRow("c1", "a.py", 1, "UNK", "config-driven", `{}`, true), "resolvable:false"},
		{"TN with an algorithm", scoreRow("c1", "a.py", 1, "TN", "comment-only", `{"algorithm":"MD5"}`, true), "empty expected"},
		{"unknown evidence", scoreRow("c1", "a.py", 1, "TP", "direct", `{"algorithm":"MD5","evidence":"proven"}`, true), "evidence"},
		{"unknown expected field", scoreRow("c1", "a.py", 1, "TP", "direct", `{"algorithm":"MD5","colour":"red"}`, true), "unknown field"},
		{"wrong language", strings.Replace(good, `"language":"x"`, `"language":"y"`, 1), "must equal its directory"},
		{"unknown flag", strings.Replace(good, `"expect_flags":[]`, `"expect_flags":["spicy"]`, 1), "unknown flag"},
		{"unknown top-level field", strings.Replace(good, `"notes":""`, `"notes":"","extra":1`, 1), "unknown field"},
		{"missing twin", strings.Replace(good, `"twin_of":null`, `"twin_of":"ghost"`, 1), "twin_of"},
		{"duplicate id", good + "\n" + good, "duplicate case id"},
		{"not json", "{nope", "invalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := scoreLoadErr(t, c.row)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
	if _, err := score.LoadTruth(fstest.MapFS{"x/other.txt": {Data: []byte("hi")}}); err == nil {
		t.Error("a directory with no ground_truth.jsonl anywhere must be an error")
	}
}

func TestScoreLoadTruthTolerances(t *testing.T) {
	// CRLF, a BOM, blank lines and a directory without labels (tools/) are fine.
	row := scoreRow("c1", "a.py", 1, "TP", "direct", `{"algorithm":"MD5"}`, true)
	fsys := fstest.MapFS{
		"x/ground_truth.jsonl": {Data: []byte("\xef\xbb\xbf" + row + "\r\n\r\n")},
		"tools/gen.py":         {Data: []byte("#")},
		"README.md":            {Data: []byte("#")},
	}
	tr, err := score.LoadTruth(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Cases) != 1 || tr.Cases[0].Path != "x/a.py" || len(tr.Languages) != 1 {
		t.Fatalf("%+v", tr)
	}
}

func TestScoreRealCorpusLoads(t *testing.T) {
	tr := scoreRealCorpus(t)
	if len(tr.Cases) < 208 || len(tr.Languages) < 12 {
		t.Fatalf("expected at least 208 cases in 12 directories, got %d in %d", len(tr.Cases), len(tr.Languages))
	}
}
