package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/verify"
)

func TestVerifyProveCommand(t *testing.T) {
	t.Parallel()
	cases := []struct{ path, fn, want string }{
		{"app/handwritten.py", "quarter_round", "encryp prove --file app/handwritten.py --func quarter_round"},
		{"app/crypto.go", "ecbByHand", "encryp prove --file app/crypto.go --func ecbByHand"},
		{"ir/sm3_O2scalar.ll", "compress", "encryp prove --file ir/sm3_O2scalar.ll --func compress"},
		{"APP/X.PY", "f", "encryp prove --file APP/X.PY --func f"},
		{"my app/crypto.go", "f", `encryp prove --file "my app/crypto.go" --func f`},
		{"app/crypto.go", "(*Digest).Sum", `encryp prove --file app/crypto.go --func "(*Digest).Sum"`},
		{"app/cé.py", "f", "encryp prove --file \"app/cé.py\" --func f"},
		// No honest command line:
		{"src/handwritten.c", "qround", ""},
		{"src/a.rs", "f", ""},
		{"app/x.py", "", ""},
		{"app/x\"y.py", "f", ""},
		{"app/$HOME.py", "f", ""},
		{"app/`id`.py", "f", ""},
		{"app/x.py", "f;rm -rf", `encryp prove --file app/x.py --func "f;rm -rf"`},
		{"app/x.py", "a\nb", ""},
		{"app/100%.py", "f", ""},
		{"-x.py", "f", ""},
		{"app/x.py", "f'g", ""},
		{`app\x.py`, "f", ""},
	}
	for _, c := range cases {
		if got := verify.ProveCommand(c.path, c.fn); got != c.want {
			t.Errorf("ProveCommand(%q, %q) = %q, want %q", c.path, c.fn, got, c.want)
		}
	}
	if got := verify.ProveCommandWithEvidence("app/x.py", "f", "proofs/out dir"); got != `encryp prove --file app/x.py --func f --evidence-dir "proofs/out dir"` {
		t.Errorf("with evidence: %q", got)
	}
	if got := verify.ProveCommandWithEvidence("app/x.py", "f", ""); got != "" {
		t.Errorf("empty evidence dir: %q", got)
	}
}

func TestVerifyProveHint(t *testing.T) {
	t.Parallel()
	mk := func(file, fn string) finding.Finding { return verifyFinding(file, fn, "ChaCha20") }
	h, ok := verify.ProveHint(mk("app/handwritten.py", "quarter_round"))
	if !ok || h.Command != "encryp prove --file app/handwritten.py --func quarter_round" || h.Note != "" {
		t.Errorf("python: %+v %v", h, ok)
	}
	h, ok = verify.ProveHint(mk("src/handwritten.c", "qround"))
	if !ok || h.Command != "" || !strings.Contains(h.Note, "LLVM IR") || !strings.Contains(h.Note, "--func qround") {
		t.Errorf("c: %+v %v", h, ok)
	}
	// Not candidates: a library call, a mention, an unresolved finding, a signal.
	for name, f := range map[string]finding.Finding{
		"called":    func() finding.Finding { f := mk("a.py", "f"); f.Evidence = "called"; return f }(),
		"mentioned": func() finding.Finding { f := mk("a.py", "f"); f.Evidence = "mentioned"; return f }(),
		"verified":  func() finding.Finding { f := mk("a.py", "f"); f.Evidence = "verified"; return f }(),
		"no func":   mk("a.py", ""),
		"unknown":   {Rule: "r", File: "a.py", Line: 1, Function: "f", Evidence: "implemented", Status: finding.StatusUnknown},
		"signal":    func() finding.Finding { f := mk("a.py", "f"); f.Flags = []string{"missing-crypto"}; return f }(),
	} {
		if _, ok := verify.ProveHint(f); ok {
			t.Errorf("%s: should not be a prove candidate", name)
		}
	}
	h, ok = verify.ProveHint(mk("src/a.rs", "f"))
	if !ok || h.Command != "" || h.Note == "" {
		t.Errorf("rust: %+v %v", h, ok)
	}
}
