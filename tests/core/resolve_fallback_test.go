package core_test

import (
	"strings"
	"testing"
)

func TestResolveLibraryFallbackNominatesNeverClaims(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"a.py": "import cryptography.hazmat.primitives.ciphers as ciphers\n\n\ndef f(k):\n    return helper(k)\n",
		"b.py": "import hashlib\n\n\ndef g(d):\n    return hashlib.md5(d)\n",
	})
	r := suppressRun(t, dir, "--format", "json", "--no-signals")
	if r.code != 0 && r.code != 1 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if !strings.Contains(r.stdout, "library-imported-unclassified") {
		t.Fatalf("no fallback finding for a file that imports a library and classifies no call:\n%s", r.stdout)
	}
	fs, _ := suppressFindings(t, dir)
	_ = fs
	off := suppressRun(t, dir, "--format", "json", "--no-signals", "--no-libraries")
	if strings.Contains(off.stdout, "library-imported-unclassified") {
		t.Errorf("--no-libraries must turn the fallback off")
	}
	// a file that already has an algorithm finding gets no fallback finding
	if strings.Count(r.stdout, "library-imported-unclassified") != 1 {
		t.Errorf("want exactly one fallback finding (a.py), got:\n%s", r.stdout)
	}
	for _, want := range []string{`"status": "unknown"`, `"evidence": "mentioned"`} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("fallback finding should be unknown and merely mentioned: missing %s", want)
		}
	}
}
