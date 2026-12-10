package core_test

import (
	"bytes"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
)

func TestFindingDecodeRefusals(t *testing.T) {
	hdr := `{"schema":"encryp-inv/findings/v0","findings":[`
	cases := []struct{ name, in, want string }{
		{"wrong schema", `{"schema":"other","findings":[]}`, "schema"},
		{"unknown field", hdr + `{"rule":"r","file":"a.py","line":1,"status":"unknown","colour":"red"}]}`, "unknown field"},
		{"absolute path", hdr + `{"rule":"r","file":"/a.py","line":1,"status":"unknown"}]}`, "repo-relative"},
		{"windows path", hdr + `{"rule":"r","file":"a\\b.py","line":1,"status":"unknown"}]}`, "forward slashes"},
		{"dotdot", hdr + `{"rule":"r","file":"../a.py","line":1,"status":"unknown"}]}`, "clean relative"},
		{"no rule", hdr + `{"file":"a.py","line":1,"status":"unknown"}]}`, "rule is required"},
		{"line zero", hdr + `{"rule":"r","file":"a.py","line":0,"status":"unknown"}]}`, "line must be"},
		{"no status", hdr + `{"rule":"r","file":"a.py","line":1}]}`, "status is required"},
		{"bad status", hdr + `{"rule":"r","file":"a.py","line":1,"status":"maybe"}]}`, "unknown status"},
		{"resolved without algorithm", hdr + `{"rule":"r","file":"a.py","line":1,"status":"resolved"}]}`, "must name an algorithm"},
		{"unknown with algorithm", hdr + `{"rule":"r","file":"a.py","line":1,"status":"unknown","algorithm":"AES"}]}`, "must not name an algorithm"},
		{"ambiguous with one candidate", hdr + `{"rule":"r","file":"a.py","line":1,"status":"ambiguous","candidates":[{"algorithm":"AES"}]}]}`, "at least two"},
		{"bad evidence", hdr + `{"rule":"r","file":"a.py","line":1,"status":"unknown","evidence":"proven"}]}`, "evidence"},
		{"bad flag", hdr + `{"rule":"r","file":"a.py","line":1,"status":"unknown","flags":["spicy"]}]}`, "unknown flag"},
		{"bad confidence", hdr + `{"rule":"r","file":"a.py","line":1,"status":"unknown","confidence":"0.9"}]}`, "confidence"},
		{"bad fingerprint", hdr + `{"rule":"r","file":"a.py","line":1,"status":"unknown","fingerprint":"abc"}]}`, "fingerprint"},
		{"two documents", `{"schema":"encryp-inv/findings/v0","findings":[]} {}`, "more than one"},
		{"not json", `[`, "invalid findings file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := finding.Decode(strings.NewReader(c.in))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
	ok := hdr + `{"rule":"r","file":"a.py","line":1,"status":"resolved","algorithm":"AES"},` +
		`{"rule":"r","file":"a.py","line":2,"status":"resolved","flags":["missing-crypto"]}]}`
	if _, err := finding.Decode(strings.NewReader("\xef\xbb\xbf" + ok)); err != nil {
		t.Fatalf("valid document (with a BOM and a signal without an algorithm) was refused: %v", err)
	}
}

func TestFindingOrderAndEncode(t *testing.T) {
	mk := func(file string, line, col int, rule string) finding.Finding {
		return finding.Finding{Rule: rule, File: file, Line: line, Col: col, Status: finding.StatusUnknown}
	}
	in := []finding.Finding{mk("b.py", 1, 0, "r"), mk("a.py", 9, 0, "r"), mk("a.py", 2, 5, "z"), mk("a.py", 2, 5, "a"), mk("a.py", 2, 1, "z")}
	var a, b bytes.Buffer
	if err := finding.Encode(&a, finding.Document{Findings: in}); err != nil {
		t.Fatal(err)
	}
	rev := []finding.Finding{in[4], in[3], in[2], in[1], in[0]}
	if err := finding.Encode(&b, finding.Document{Findings: rev}); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Fatal("encoding must not depend on input order")
	}
	if in[0].File != "b.py" {
		t.Fatal("Encode must not reorder its input")
	}
	d, err := finding.Decode(&a)
	if err != nil {
		t.Fatal(err)
	}
	want := [][3]any{{"a.py", 2, 1}, {"a.py", 2, 5}, {"a.py", 2, 5}, {"a.py", 9, 0}, {"b.py", 1, 0}}
	for i, w := range want {
		f := d.Findings[i]
		if f.File != w[0] || f.Line != w[1] || f.Col != w[2] {
			t.Errorf("position %d: %s:%d:%d", i, f.File, f.Line, f.Col)
		}
	}
	if d.Findings[1].Rule != "a" || d.Findings[2].Rule != "z" {
		t.Errorf("rule is the tie-break after path, line and column")
	}
}

func TestFindingFingerprint(t *testing.T) {
	mk := func(line int) finding.Finding {
		return finding.Finding{Rule: "r.aes", File: "a.py", Line: line, Function: "f", Algorithm: "AES", Mode: "ECB", KeyBits: 128, Status: finding.StatusResolved}
	}
	one := []finding.Finding{mk(10), mk(20)}
	finding.Finalize(one)
	shifted := []finding.Finding{mk(110), mk(120)}
	shifted[0].Severity, shifted[0].Evidence, shifted[0].Flags = "high", "called", []string{"weak"}
	finding.Finalize(shifted)
	for i := range one {
		if one[i].Fingerprint != shifted[i].Fingerprint {
			t.Errorf("fingerprint %d must not depend on line numbers, severity, evidence or flags", i)
		}
	}
	if one[0].Fingerprint == one[1].Fingerprint {
		t.Error("two identical calls in one function need different fingerprints")
	}
	if one[0].ID != "F0001" || one[1].ID != "F0002" {
		t.Errorf("ids %q %q", one[0].ID, one[1].ID)
	}
	other := []finding.Finding{mk(10)}
	other[0].Mode = "GCM"
	finding.Finalize(other)
	if other[0].Fingerprint == one[0].Fingerprint {
		t.Error("a different mode is a different finding")
	}
	d := finding.Document{Schema: finding.SchemaVersion, Findings: one}
	if err := d.Validate(); err != nil {
		t.Errorf("finalized findings must validate: %v", err)
	}
}
