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
	resolveWant(t, u, "unknown", "", "is not a literal or a resolved constant")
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

func TestResolveMultiHopResolvesOnlyPassedValue(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("wrappers_py"), scan.Options{})
	// The literal is passed through both wrappers and resolves at the callsite.
	f := resolveOne(t, res, "app/main.py", 23)
	resolveWant(t, f, "resolved", "MD5", "through wrapper outer")
	if fs := resolveAt(res, "util/crypto_utils.py", 14); len(fs) != 0 {
		t.Errorf("folded inner wrapper still reported at its definition: %+v", fs)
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
	resolveWant(t, resolveOne(t, res, "src/fx/Caller.java", 9), "unknown", "", "is not a literal or a resolved constant")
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

func TestResolveWrapperWP6Acceptance(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		files      map[string]string
		callFile   string
		callLine   int
		wantAlg    string // empty means negative: expect no finding at callFile:callLine
		foldedFile string
		foldedLine int
		wantBits   int
	}{
		{
			name: "js relative require",
			files: map[string]string{
				"util.js":   "function digest(alg,d){ return crypto.createHash(alg).update(d) }\n",
				"caller.js": "const {digest} = require('./util');\ndigest('md5',x);\n",
			},
			callFile:   "caller.js",
			callLine:   2,
			wantAlg:    "MD5",
			foldedFile: "util.js",
			foldedLine: 1,
		},
		{
			name: "ts relative import",
			files: map[string]string{
				"util.ts":   "export function digest(alg: string, d: Uint8Array){ return crypto.createHash(alg).update(d); }\n",
				"caller.ts": "import {digest} from './util';\ndigest('md5', x);\n",
			},
			callFile:   "caller.ts",
			callLine:   2,
			wantAlg:    "MD5",
			foldedFile: "util.ts",
			foldedLine: 1,
		},
		{
			name: "ts relative import from js",
			files: map[string]string{
				"util.js":   "function digest(alg,d){ return crypto.createHash(alg).update(d) }\n",
				"caller.ts": "import {digest} from './util';\ndigest('md5', x);\n",
			},
			callFile:   "caller.ts",
			callLine:   2,
			wantAlg:    "MD5",
			foldedFile: "util.js",
			foldedLine: 1,
		},
		{
			name: "js index resolution and destructured alignment",
			files: map[string]string{
				"util/index.js": "function digest({ignored}, alg, d){ return crypto.createHash(alg).update(d); }\n",
				"caller.js":     "const {digest} = require('./util');\ndigest({}, 'md5', x);\n",
			},
			callFile: "caller.js",
			callLine: 2,
			wantAlg:  "MD5",
		},
		{
			name: "c static same file",
			files: map[string]string{
				"a.c": "#include <openssl/evp.h>\n\nstatic const EVP_MD *pick(const char *n){ return EVP_get_digestbyname(n); }\n\nvoid run(void) {\n    pick(\"MD5\");\n}\n",
			},
			callFile:   "a.c",
			callLine:   6,
			wantAlg:    "MD5",
			foldedFile: "a.c",
			foldedLine: 3,
		},
		{
			name: "python relative import",
			files: map[string]string{
				"pkg/__init__.py": "",
				"pkg/helpers.py":  "import hashlib\n\ndef f(alg):\n    return hashlib.new(alg)\n",
				"pkg/main.py":     "from .helpers import f\n\ndef run():\n    return f(\"md5\")\n",
			},
			callFile:   "pkg/main.py",
			callLine:   4,
			wantAlg:    "MD5",
			foldedFile: "pkg/helpers.py",
			foldedLine: 4,
		},
		{
			name: "python parent relative import",
			files: map[string]string{
				"pkg/__init__.py":     "",
				"pkg/helpers.py":      "import hashlib\n\ndef f(alg):\n    return hashlib.new(alg)\n",
				"pkg/sub/__init__.py": "",
				"pkg/sub/main.py":     "from ..helpers import f\n\ndef run():\n    return f(\"md5\")\n",
			},
			callFile: "pkg/sub/main.py",
			callLine: 4,
			wantAlg:  "MD5",
		},
		{
			name: "go module positive",
			files: map[string]string{
				"go.mod": "module example.com/me\n\ngo 1.23\n",
				"util/util.go": `package util

import (
	"crypto/rand"
	"crypto/rsa"
)

func Gen(bits int) {
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}
`,
				"app/app.go": `package app

import "example.com/me/util"

func run() {
	util.Gen(1024)
}
`,
			},
			callFile: "app/app.go",
			callLine: 6,
			wantAlg:  "RSA",
			wantBits: 1024,
		},
		{
			name: "c non-static cross file",
			files: map[string]string{
				"a.c": "#include <openssl/evp.h>\nconst EVP_MD *pick(const char *n){ return EVP_get_digestbyname(n); }\n",
				"b.c": "void run(void) {\n    pick(\"MD5\");\n}\n",
			},
			callFile: "b.c",
			callLine: 2,
			wantAlg:  "MD5",
		},
		{
			name: "csharp same file",
			files: map[string]string{
				"A.cs": "using System.Security.Cryptography;\nclass C {\n    RSA make(int bits) { return RSA.Create(bits); }\n    void run() { make(1024); }\n}\n",
			},
			callFile: "A.cs",
			callLine: 4,
			wantAlg:  "RSA",
			wantBits: 1024,
		},
		{
			name: "rust same file",
			files: map[string]string{
				"a.rs": "fn make(bits: usize) { let _ = rsa::RsaPrivateKey::new(&mut rng, bits); }\nfn run() { make(1024); }\n",
			},
			callFile: "a.rs",
			callLine: 2,
			wantAlg:  "RSA",
			wantBits: 1024,
		},
		{
			name: "go nested module longest match",
			files: map[string]string{
				"go.mod":     "module example.com/me\n\ngo 1.23\n",
				"sub/go.mod": "module example.com/me/sub\n\ngo 1.23\n",
				"sub/u/u.go": "package u\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc Gen(bits int) {\n\t_, _ = rsa.GenerateKey(rand.Reader, bits)\n}\n",
				"app/app.go": "package app\n\nimport \"example.com/me/sub/u\"\n\nfunc run() {\n\tu.Gen(1024)\n}\n",
			},
			callFile: "app/app.go",
			callLine: 6,
			wantAlg:  "RSA",
			wantBits: 1024,
		},
		// Negatives
		{
			name: "negative two js digest definitions in one file",
			files: map[string]string{
				"util.js":   "function digest(alg,d){ return crypto.createHash(alg).update(d) }\nfunction digest(alg,d){ return crypto.createHash(alg).update(d) }\n",
				"caller.js": "const {digest} = require('./util');\ndigest('md5',x);\n",
			},
			callFile: "caller.js",
			callLine: 2,
		},
		{
			name: "negative go external module with local util",
			files: map[string]string{
				"go.mod": "module example.com/me\n\ngo 1.23\n",
				"util/util.go": `package util

import (
	"crypto/rand"
	"crypto/rsa"
)

func Gen(bits int) {
	_, _ = rsa.GenerateKey(rand.Reader, bits)
}
`,
				"app/app.go": `package app

import "github.com/other/x/util"

func run() {
	util.Gen(1024)
}
`,
			},
			callFile: "app/app.go",
			callLine: 6,
		},
		{
			name: "negative js bare package require",
			files: map[string]string{
				"util.js":   "function digest(alg,d){ return crypto.createHash(alg).update(d) }\n",
				"caller.js": "const {digest} = require('util');\ndigest('md5',x);\n",
			},
			callFile: "caller.js",
			callLine: 2,
		},
		{
			name: "negative c static called from another file",
			files: map[string]string{
				"a.c": "#include <openssl/evp.h>\nstatic const EVP_MD *pick(const char *n){ return EVP_get_digestbyname(n); }\n",
				"b.c": "void run(void) {\n    pick(\"MD5\");\n}\n",
			},
			callFile: "b.c",
			callLine: 2,
		},
		{
			name: "negative c multiple non-static definitions",
			files: map[string]string{
				"a.c":    "#include <openssl/evp.h>\nconst EVP_MD *pick(const char *n){ return EVP_get_digestbyname(n); }\n",
				"c.c":    "#include <openssl/evp.h>\nconst EVP_MD *pick(const char *n){ return EVP_get_digestbyname(n); }\n",
				"main.c": "void run(void) {\n    pick(\"MD5\");\n}\n",
			},
			callFile: "main.c",
			callLine: 2,
		},
		{
			name: "negative csharp cross file",
			files: map[string]string{
				"A.cs": "using System.Security.Cryptography;\nclass A { public RSA make(int bits) { return RSA.Create(bits); } }\n",
				"B.cs": "class B { void run() { make(1024); } }\n",
			},
			callFile: "B.cs",
			callLine: 1,
		},
		{
			name: "negative rust cross file",
			files: map[string]string{
				"a.rs": "pub fn make(bits: usize) { let _ = rsa::RsaPrivateKey::new(&mut rng, bits); }\n",
				"b.rs": "fn run() { make(1024); }\n",
			},
			callFile: "b.rs",
			callLine: 1,
		},
		{
			name: "negative python relative import escaping root",
			files: map[string]string{
				"helpers.py": "import hashlib\n\ndef f(alg):\n    return hashlib.new(alg)\n",
				"main.py":    "from ..helpers import f\n\ndef run():\n    return f(\"md5\")\n",
			},
			callFile: "main.py",
			callLine: 4,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := resolveTree(t, tc.files)
			res := resolveScan(t, dir, scan.Options{})
			if tc.wantAlg == "" {
				if fs := resolveAt(res, tc.callFile, tc.callLine); len(fs) != 0 {
					t.Errorf("%s:%d: got findings %+v, want none", tc.callFile, tc.callLine, fs)
				}
				return
			}
			if fs := resolveAt(res, tc.callFile, tc.callLine); len(fs) != 1 {
				t.Fatalf("%s:%d: %d findings, want 1 (all findings: %+v, stats: %+v)", tc.callFile, tc.callLine, len(fs), res.Document.Findings, res.Stats.Resolve)
			}
			f := resolveOne(t, res, tc.callFile, tc.callLine)
			resolveWant(t, f, "resolved", tc.wantAlg, "through wrapper")
			if tc.wantBits != 0 && f.KeyBits != tc.wantBits {
				t.Errorf("key_bits %d, want %d", f.KeyBits, tc.wantBits)
			}
			if tc.foldedFile != "" {
				if fs := resolveAt(res, tc.foldedFile, tc.foldedLine); len(fs) != 0 {
					t.Errorf("wrapper definition at %s:%d was not folded: %+v", tc.foldedFile, tc.foldedLine, fs)
				}
			}
		})
	}
}
