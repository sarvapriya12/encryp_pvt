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
	if !strings.Contains(r.stdout, `"leads"`) || !strings.Contains(r.stdout, "imports cryptography.hazmat.primitives.ciphers") {
		t.Fatalf("no dependency lead for the unclassified import:\n%s", r.stdout)
	}
	fs, _ := suppressFindings(t, dir)
	_ = fs
	off := suppressRun(t, dir, "--format", "json", "--no-signals", "--no-libraries")
	if strings.Contains(off.stdout, `"leads"`) {
		t.Errorf("--no-libraries must turn dependency leads off")
	}
	// A file with an algorithm finding needs no dependency lead.
	if strings.Count(r.stdout, "imports cryptography.hazmat.primitives.ciphers") != 1 {
		t.Errorf("want exactly one dependency lead (a.py), got:\n%s", r.stdout)
	}
	if strings.Contains(r.stdout, "library-imported-unclassified") {
		t.Error("import lead counted as an operation")
	}
}
