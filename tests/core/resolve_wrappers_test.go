package core_test

import (
	"reflect"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

func TestResolveWrapperOneHopPython(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("wrappers_py"), scan.Options{})

	// calls through the wrapper resolve through their argument
	resolveWant(t, resolveOne(t, res, "app/main.py", 7), "resolved", "SHA-1", "through wrapper digest_with (util/crypto_utils.py:5)")
	resolveWant(t, resolveOne(t, res, "app/main.py", 11), "resolved", "MD5") // keyword argument
	resolveWant(t, resolveOne(t, res, "app/main.py", 15), "resolved", "SHA-256")
	for _, line := range []int{7, 11, 15} {
		if f := resolveOne(t, res, "app/main.py", line); f.Confidence != "medium" || f.Evidence != "called" {
			t.Errorf("line %d: confidence %q evidence %q, want medium and called (derived through a name match)", line, f.Confidence, f.Evidence)
		}
	}
	// a non-literal argument stays unknown and says how far the scanner got
	u := resolveOne(t, res, "app/main.py", 19)
	resolveWant(t, u, "unknown", "", "algo is not a literal", "second wrapper hop")
	// the definition's own finding is replaced by the call sites' findings
	if fs := resolveAt(res, "util/crypto_utils.py", 6); len(fs) != 0 {
		t.Errorf("the wrapper definition still reports a finding: %+v", fs)
	}
	// a function that fixes the algorithm is not a wrapper: its own finding stays
	resolveWant(t, resolveOne(t, res, "util/crypto_utils.py", 10), "resolved", "MD5")
	if fs := resolveAt(res, "app/main.py", 27); len(fs) != 0 {
		t.Errorf("a call to a fixed function must not repeat its finding: %+v", fs)
	}
}

func TestResolveMultiHopIsUnknownNeverGuessed(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("wrappers_py"), scan.Options{})
	// outer("md5", ...) reaches digest_with only through outer: two hops
	if fs := resolveAt(res, "app/main.py", 23); len(fs) != 0 {
		t.Errorf("the call to the two-hop chain must not be resolved: %+v", fs)
	}
	f := resolveOne(t, res, "util/crypto_utils.py", 14)
	resolveWant(t, f, "unknown", "", "n is a parameter of outer", "deeper chains are not followed")
	for _, f := range res.Document.Findings {
		if f.Algorithm == "MD5" && f.File == "app/main.py" && f.Line == 23 {
			t.Errorf("MD5 was guessed through two hops: %+v", f)
		}
	}
}

func TestResolveWrapperWithoutCallSitesKeepsItsFinding(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("wrapper_nocalls"), scan.Options{})
	f := resolveOne(t, res, "lib.py", 6)
	resolveWant(t, f, "unknown", "", "is a wrapper", "no call to it was found in the repository")
}

func TestResolveSharedNamesAreAmbiguousNotPicked(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("collisions"), scan.Options{})
	// both definitions are wrappers but give different answers for "md5"
	f := resolveOne(t, res, "app/main.py", 5)
	if f.Status != "ambiguous" {
		t.Fatalf("status %q, want ambiguous: %+v", f.Status, f)
	}
	if got := resolveCandidates(f); !reflect.DeepEqual(got, []string{"MD5", "PBKDF2"}) {
		t.Errorf("candidates %v, want [MD5 PBKDF2]", got)
	}
	for _, want := range []string{"pkg1/util.py:4", "pkg2/util.py:4"} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail %q does not list the candidate definition %s", f.Detail, want)
		}
	}
	// one candidate is a wrapper and one is not: unknown, both listed
	g := resolveOne(t, res, "app/main.py", 9)
	resolveWant(t, g, "unknown", "", "pkg1/util.py:8", "pkg2/util.py:8", "not guessed")
	if g.Rule != "resolve-ambiguous-callee" {
		t.Errorf("rule %q, want resolve-ambiguous-callee", g.Rule)
	}
}

func TestResolveSharedNameWithSameAnswerIsOneFinding(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"a/util.py": "import hashlib\n\n\ndef helper(name):\n    return hashlib.new(name)\n",
		"b/util.py": "import hashlib\n\n\ndef helper(name):\n    return hashlib.new(name)\n",
		"main/m.py": "import util\n\n\ndef go():\n    return util.helper(\"sha1\")\n",
	})
	res := resolveScan(t, dir, scan.Options{})
	f := resolveOne(t, res, "main/m.py", 5)
	resolveWant(t, f, "resolved", "SHA-1", "give the same answer")
}

func TestResolveNoResolveRestoresSingleFileBehaviour(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("wrappers_py"), scan.Options{NoResolve: true})
	// the wrapper definition reports its unknown, the call sites report nothing
	f := resolveOne(t, res, "util/crypto_utils.py", 6)
	resolveWant(t, f, "unknown", "")
	if fs := resolveAt(res, "app/main.py", 7); len(fs) != 0 {
		t.Errorf("with --no-resolve a wrapper call must not be read: %+v", fs)
	}
	if res.Stats.Resolve != nil {
		t.Errorf("Stats.Resolve = %+v, want nil", res.Stats.Resolve)
	}
}

func TestResolveWrapperJava(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"src/fx/Hashing.java": `package fx;

import java.security.MessageDigest;

public class Hashing {
    public static byte[] digest(String algo, byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance(algo);
        return md.digest(data);
    }
}
`,
		"src/fx/Caller.java": `package fx;

public class Caller {
    byte[] weak(byte[] d) throws Exception {
        return Hashing.digest("MD5", d);
    }

    byte[] variable(String a, byte[] d) throws Exception {
        return Hashing.digest(a, d);
    }
}
`,
	})
	res := resolveScan(t, dir, scan.Options{})
	resolveWant(t, resolveOne(t, res, "src/fx/Caller.java", 5), "resolved", "MD5", "through wrapper Hashing.digest")
	resolveWant(t, resolveOne(t, res, "src/fx/Caller.java", 9), "unknown", "", "a is a parameter of variable")
	if fs := resolveAt(res, "src/fx/Hashing.java", 7); len(fs) != 0 {
		t.Errorf("the wrapper definition still reports a finding: %+v", fs)
	}
}

func TestResolveWrapperGo(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"keys/keys.go": `package keys

import (
	"crypto/rand"
	"crypto/rsa"
)

func Generate(bits int) {
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}
`,
		"app/app.go": `package app

import "example.com/m/keys"

func weak() {
	keys.Generate(1024)
}
`,
	})
	res := resolveScan(t, dir, scan.Options{})
	f := resolveOne(t, res, "app/app.go", 6)
	resolveWant(t, f, "resolved", "RSA", "through wrapper Generate")
	if f.KeyBits != 1024 {
		t.Errorf("key_bits %d, want 1024", f.KeyBits)
	}
	if fs := resolveAt(res, "keys/keys.go", 9); len(fs) != 0 {
		t.Errorf("the wrapper definition still reports a finding: %+v", fs)
	}
}

func TestResolveWrapperMethodsThroughSelf(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"svc.py": `import hashlib


class Svc:
    def digest(self, algo, data):
        return hashlib.new(algo, data)

    def run(self, data):
        return self.digest("sha1", data)

    def other(self, data):
        return other_obj.digest("md5", data)
`,
	})
	res := resolveScan(t, dir, scan.Options{})
	resolveWant(t, resolveOne(t, res, "svc.py", 9), "resolved", "SHA-1", "through wrapper Svc.digest")
	// a receiver of unknown type is never matched to a definition
	if fs := resolveAt(res, "svc.py", 12); len(fs) != 0 {
		t.Errorf("a call on an untyped receiver must not be read through a wrapper: %+v", fs)
	}
}

func TestResolveWrapperKeepsOtherFindingsIdentical(t *testing.T) {
	t.Parallel()
	// resolve on and off agree on a tree with no wrapper, constant or config read
	dir := resolveTree(t, map[string]string{
		"a.py": "import hashlib\n\n\ndef f(d):\n    return hashlib.md5(d)\n",
		"b.go": "package b\n\nimport \"crypto/sha1\"\n\nfunc F(d []byte) { _ = sha1.Sum(d) }\n",
	})
	on := resolveScan(t, dir, scan.Options{})
	off := resolveScan(t, dir, scan.Options{NoResolve: true})
	if !reflect.DeepEqual(on.Document.Findings, off.Document.Findings) {
		t.Errorf("findings differ:\n on: %+v\noff: %+v", on.Document.Findings, off.Document.Findings)
	}
	if on.Stats.Resolve == nil || on.Stats.Resolve.Wrappers != 0 {
		t.Errorf("stats: %+v", on.Stats.Resolve)
	}
	var _ = finding.StatusResolved
}
