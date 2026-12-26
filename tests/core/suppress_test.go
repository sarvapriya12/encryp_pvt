package core_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/commands"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/suppress"
)

func TestSuppressInlineDirectives(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"m.py": suppressPy})
	fs, r := suppressFindings(t, dir)
	for _, line := range []int{5, 10} {
		f, ok := suppressByLine(fs, "m.py", line)
		if !ok || f.Suppressed == nil || f.Suppressed.Kind != finding.SuppressInline || f.Suppressed.Reason == "" {
			t.Errorf("line %d: want an inline suppression with a reason, got %+v", line, f)
		}
	}
	if f, _ := suppressByLine(fs, "m.py", 5); f.Suppressed != nil && f.Suppressed.Source != "m.py:5" {
		t.Errorf("source %q, want m.py:5", f.Suppressed.Source)
	}
	if f, _ := suppressByLine(fs, "m.py", 10); f.Suppressed != nil && !strings.Contains(f.Suppressed.Reason, "the line above") {
		t.Errorf("reason %q", f.Suppressed.Reason)
	}
	// no reason: not applied, and the user is told
	if f, ok := suppressByLine(fs, "m.py", 14); !ok || f.Suppressed != nil {
		t.Errorf("a directive without a reason must not suppress: %+v", f)
	}
	if !strings.Contains(r.err, "m.py:14") || !strings.Contains(r.err, "no reason") {
		t.Errorf("stderr should warn about line 14: %q", r.err)
	}
	// untouched finding
	if f, ok := suppressByLine(fs, "m.py", 18); !ok || f.Suppressed != nil {
		t.Errorf("line 18 must stay active: %+v", f)
	}
	// a suppressed finding keeps its status, evidence and algorithm
	if f, _ := suppressByLine(fs, "m.py", 5); f.Status != "resolved" || f.Algorithm != "MD5" || f.Evidence != "called" {
		t.Errorf("suppression changed the finding: %+v", f)
	}
}

func TestSuppressedFindingsDoNotFailTheRun(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"m.py": "import hashlib\n\n\ndef auth_hash(d):\n    return hashlib.md5(d)  # encrypp-inv:ignore python-hashlib-md5 -- accepted legacy authentication hash\n",
	})
	if _, r := suppressFindings(t, dir, "--fail-on", "weak"); r.code != 0 {
		t.Errorf("exit %d, want 0: the only finding is suppressed\nstderr: %s", r.code, r.err)
	}
	dir2 := resolveTree(t, map[string]string{"m.py": "import hashlib\n\n\ndef auth_hash(d):\n    return hashlib.md5(d)\n"})
	if _, r := suppressFindings(t, dir2, "--fail-on", "weak"); r.code != 1 {
		t.Errorf("exit %d, want 1", r.code)
	}
	// --no-suppress turns it back on
	if _, r := suppressFindings(t, dir, "--fail-on", "weak", "--no-suppress"); r.code != 1 {
		t.Errorf("--no-suppress: exit %d, want 1", r.code)
	}
}

func TestSuppressTextHidesUntilAsked(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"m.py": "import hashlib\n\n\ndef a(d):\n    return hashlib.md5(d)  # encrypp-inv:ignore python-hashlib-md5 -- checksum of a cache key\n\n\ndef b(d):\n    return hashlib.sha1(d)\n",
	})
	plain := suppressRun(t, dir, "--no-signals", "--no-libraries")
	if strings.Contains(plain.stdout, "MD5") || !strings.Contains(plain.stdout, "SHA-1") {
		t.Errorf("default text must hide the suppressed finding:\n%s", plain.stdout)
	}
	shown := suppressRun(t, dir, "--no-signals", "--no-libraries", "--show-suppressed")
	if !strings.Contains(shown.stdout, "MD5") || !strings.Contains(shown.stdout, "SUPPRESSED") || !strings.Contains(shown.stdout, "checksum of a cache key") {
		t.Errorf("--show-suppressed must list it with the reason:\n%s", shown.stdout)
	}
}

func TestSuppressIgnoreFile(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"legacy/a.py":           "import hashlib\n\n\ndef a(d):\n    return hashlib.md5(d)\n",
		"new/b.py":              "import hashlib\n\n\ndef b(d):\n    return hashlib.md5(d)\n",
		suppress.IgnoreFileName: "# accepted\nlegacy/** python-hashlib-md5 -- migrating in Q3\nnew/** nothing-matches -- stale\n",
	})
	fs, r := suppressFindings(t, dir, "--stats")
	a, _ := suppressByLine(fs, "legacy/a.py", 5)
	if a.Suppressed == nil || a.Suppressed.Kind != finding.SuppressIgnoreFile || a.Suppressed.Reason != "migrating in Q3" || a.Suppressed.Source != suppress.IgnoreFileName+":2" {
		t.Errorf("legacy: %+v", a.Suppressed)
	}
	if b, _ := suppressByLine(fs, "new/b.py", 5); b.Suppressed != nil {
		t.Errorf("new/b.py must stay active: %+v", b.Suppressed)
	}
	if !strings.Contains(r.err, "nothing-matches") {
		t.Errorf("--stats should name the unused suppression:\n%s", r.err)
	}
}

func TestSuppressIgnoreFileErrors(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		text string
		line int
	}{
		"no reason":     {"a/** r\n", 1},
		"empty reason":  {"# c\n\na/** r --   \n", 3},
		"one field":     {"a/** -- why\n", 1},
		"three fields":  {"a/** b c -- why\n", 1},
		"second broken": {"a/** r -- ok\nbroken\n", 2},
	}
	for name, tc := range cases {
		_, err := suppress.ParseIgnoreFile("sup", []byte(tc.text))
		var se *suppress.Error
		if err == nil || !asSuppressError(err, &se) || se.Line != tc.line {
			t.Errorf("%s: err %v, want a *suppress.Error at line %d", name, err, tc.line)
		}
	}
	dir := resolveTree(t, map[string]string{"a.py": "x = 1\n", suppress.IgnoreFileName: "a.py\n"})
	if r := suppressRun(t, dir); r.code != commands.ExitUsage || !strings.Contains(r.err, suppress.IgnoreFileName+":1") {
		t.Errorf("a malformed suppressions file is a usage error: exit %d %q", r.code, r.err)
	}
}

func asSuppressError(err error, target **suppress.Error) bool {
	e, ok := err.(*suppress.Error)
	if ok {
		*target = e
	}
	return ok
}

func TestSuppressRuleMatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pattern, rule string
		want          bool
	}{
		{"python-hashlib-md5", "python-hashlib-md5", true},
		{"python-hashlib-md5", "python-hashlib-md5x", false},
		{"python-hashlib-*", "python-hashlib-sha1", true},
		{"python-*", "go-crypto-md5", false},
		{"*", "anything", true},
		{"all", "anything", true},
		{"", "x", false},
	}
	for _, tt := range tests {
		if got := suppress.RuleMatch(tt.pattern, tt.rule); got != tt.want {
			t.Errorf("RuleMatch(%q, %q) = %v, want %v", tt.pattern, tt.rule, got, tt.want)
		}
	}
}

func TestSuppressBaselineRoundTrip(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"m.py": "import hashlib\n\n\ndef auth_hash(d):\n    return hashlib.md5(d)\n",
	})
	base := filepath.Join(t.TempDir(), "baseline.json")
	if r := suppressRun(t, dir, "--no-signals", "--no-libraries", "--write-baseline", base); r.code != 0 {
		t.Fatalf("--write-baseline exit %d: %s", r.code, r.err)
	}
	raw, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(suppress.BaselineSchema)) {
		t.Errorf("baseline lacks the schema string: %s", raw)
	}
	// the same code is accepted
	fs, r := suppressFindings(t, dir, "--baseline", base, "--fail-on", "weak")
	f, _ := suppressByLine(fs, "m.py", 5)
	if f.Suppressed == nil || f.Suppressed.Kind != finding.SuppressBaseline || r.code != 0 {
		t.Errorf("baseline did not accept the finding (exit %d): %+v", r.code, f.Suppressed)
	}
	// moving the call to another line keeps the fingerprint: still accepted
	if err := os.WriteFile(filepath.Join(dir, "m.py"), []byte("import hashlib\n\n# comment\n\n\ndef auth_hash(d):\n    return hashlib.md5(d)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, r = suppressFindings(t, dir, "--baseline", base, "--fail-on", "weak")
	if f, _ := suppressByLine(fs, "m.py", 7); f.Suppressed == nil || r.code != 0 {
		t.Errorf("a moved finding must stay accepted (exit %d): %+v", r.code, f)
	}
	// a new finding is not
	if err := os.WriteFile(filepath.Join(dir, "n.py"), []byte("import hashlib\n\n\ndef token_hash(d):\n    return hashlib.sha1(d)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, r = suppressFindings(t, dir, "--baseline", base, "--fail-on", "weak")
	if f, _ := suppressByLine(fs, "n.py", 5); f.Suppressed != nil || r.code != 1 {
		t.Errorf("a new finding must fail the run (exit %d): %+v", r.code, f)
	}
	// the baseline entry for removed code is reported as stale with --stats
	if err := os.Remove(filepath.Join(dir, "m.py")); err != nil {
		t.Fatal(err)
	}
	_, r = suppressFindings(t, dir, "--baseline", base, "--stats")
	if !strings.Contains(r.err, "baseline entry") {
		t.Errorf("stale baseline entry not reported:\n%s", r.err)
	}
}

func TestSuppressBaselineParseErrors(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"not json":     "nope",
		"wrong schema": `{"schema":"other/v1","entries":[]}`,
		"empty":        ``,
	} {
		if _, err := suppress.ParseBaseline("b.json", []byte(text)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	dir := resolveTree(t, map[string]string{"a.py": "x = 1\n", "b.json": "nope"})
	if r := suppressRun(t, dir, "--baseline", filepath.Join(dir, "b.json")); r.code != commands.ExitUsage {
		t.Errorf("exit %d, want 2", r.code)
	}
	if r := suppressRun(t, dir, "--baseline", filepath.Join(dir, "missing.json")); r.code != commands.ExitUsage {
		t.Errorf("missing baseline: exit %d, want 2", r.code)
	}
}

func TestSuppressedFindingValidation(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"m.py": suppressPy})
	fs, _ := suppressFindings(t, dir)
	var f finding.Finding
	for _, x := range fs {
		if x.Suppressed != nil {
			f = x
			break
		}
	}
	if f.Suppressed == nil {
		t.Fatal("no suppressed finding")
	}
	doc := finding.Document{Schema: finding.SchemaVersion, Findings: []finding.Finding{f}}
	for name, mut := range map[string]func(*finding.Suppression){
		"no reason": func(s *finding.Suppression) { s.Reason = "" },
		"bad kind":  func(s *finding.Suppression) { s.Kind = "magic" },
	} {
		g := f
		s := *f.Suppressed
		mut(&s)
		g.Suppressed = &s
		d := doc
		d.Findings = []finding.Finding{g}
		if err := d.Validate(); err == nil {
			t.Errorf("%s: Validate accepted a bad suppression", name)
		}
	}
}

func TestSuppressDoesNotChangeFingerprints(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"m.py": suppressPy})
	a, _ := suppressFindings(t, dir)
	b, _ := suppressFindings(t, dir, "--no-suppress")
	if len(a) != len(b) {
		t.Fatalf("suppression changed the number of findings: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Fingerprint != b[i].Fingerprint || a[i].ID != b[i].ID {
			t.Errorf("finding %d: fingerprint or id changed by suppression", i)
		}
	}
}

func TestSuppressDirectiveInsideStringIsIgnored(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"m.py": "import hashlib\n\n\ndef a(d):\n    s = \"encrypp-inv:ignore python-hashlib-md5 -- not a comment\"\n    return hashlib.md5(d)\n",
	})
	fs, _ := suppressFindings(t, dir)
	if f, ok := suppressByLine(fs, "m.py", 6); !ok || f.Suppressed != nil {
		t.Errorf("a directive inside a string literal must not suppress: %+v", f)
	}
}
