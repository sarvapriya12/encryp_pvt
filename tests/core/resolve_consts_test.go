package core_test

import (
	"testing"

	"encrypinv/internal/core/scan"
)

func TestResolveConstantAcrossFilesPython(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("consts_py"), scan.Options{})
	for _, line := range []int{8, 12} {
		f := resolveOne(t, res, "app/main.py", line)
		resolveWant(t, f, "resolved", "SHA-1", `"sha1" via const ALGO at settings.py:1`)
		if f.Confidence != "medium" {
			t.Errorf("line %d: confidence %q, want medium (a name match across files)", line, f.Confidence)
		}
	}
}

func TestResolveConflictingConstantsStayUnknown(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("consts_py"), scan.Options{})
	f := resolveOne(t, res, "app/main.py", 16)
	resolveWant(t, f, "unknown", "", "constants that disagree", `a/cfg.py:1 = "md5"`, `b/cfg.py:1 = "sha1"`, "not guessed")
}

func TestResolveConstantJava(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"src/fx/Names.java": `package fx;

public final class Names {
    public static final String DIGEST = "SHA-1";
}
`,
		"src/fx/Use.java": `package fx;

import java.security.MessageDigest;

public class Use {
    byte[] d(byte[] x) throws Exception {
        return MessageDigest.getInstance(Names.DIGEST).digest(x);
    }
}
`,
	})
	res := resolveScan(t, dir, scan.Options{})
	resolveWant(t, resolveOne(t, res, "src/fx/Use.java", 7), "resolved", "SHA-1", "Names.DIGEST")
}

func TestResolveConstantGo(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"names/names.go": "package names\n\nconst Bits = 1024\n",
		"app/app.go": `package app

import (
	"crypto/rand"
	"crypto/rsa"

	"example.com/m/names"
)

func weak() {
	_, _ = rsa.GenerateKey(rand.Reader, names.Bits)
}
`,
	})
	res := resolveScan(t, dir, scan.Options{})
	f := resolveOne(t, res, "app/app.go", 11)
	resolveWant(t, f, "resolved", "RSA", "key-bits 1024 via const Bits at names/names.go:3")
	if f.KeyBits != 1024 {
		t.Errorf("key_bits %d, want 1024", f.KeyBits)
	}
}

func TestResolveConstantNotImportedIsNotUsed(t *testing.T) {
	t.Parallel()
	// the constant exists in the repository but this file never imports its module
	dir := resolveTree(t, map[string]string{
		"settings.py": "ALGO = \"md5\"\n",
		"main.py":     "import hashlib\n\n\ndef f():\n    return hashlib.new(ALGO)\n",
	})
	res := resolveScan(t, dir, scan.Options{})
	f := resolveOne(t, res, "main.py", 5)
	if f.Status != "unknown" {
		t.Errorf("status %q, want unknown: a constant of a module the file does not import must not be used: %+v", f.Status, f)
	}
}

func TestResolveRebindingInsideFunctionIsNotFollowedAcrossFiles(t *testing.T) {
	t.Parallel()
	// a local name shadows the imported constant: the use is a parameter, not the constant
	dir := resolveTree(t, map[string]string{
		"settings.py": "ALGO = \"md5\"\n",
		"main.py":     "import hashlib\nfrom settings import ALGO\n\n\ndef f(ALGO):\n    return hashlib.new(ALGO)\n",
	})
	res := resolveScan(t, dir, scan.Options{})
	f := resolveOne(t, res, "main.py", 6)
	if f.Status == "resolved" {
		t.Errorf("a parameter shadowing a constant was resolved to the constant: %+v", f)
	}
}
