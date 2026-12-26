package core_test

import (
	"maps"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
)

// A value defined in one file and used in another, for each language: used
// directly, and passed through a helper. The "not linked" cases hold the same
// names without the import, include or qualifier that connects them, and must
// not be followed.

type xfCase struct {
	lang   string
	shared map[string]string // the files that define the value
	direct map[string]string
	helper map[string]string
	apart  map[string]string // not linked: nothing may be claimed
}

func xfJS(lang, ext, head string) xfCase {
	imp := head + "import { ALG } from \"./consts\";\n"
	return xfCase{
		lang:   lang,
		shared: map[string]string{"consts." + ext: "export const ALG = \"md5\";\n"},
		direct: map[string]string{"a." + ext: imp + "crypto.createHash(ALG);\n"},
		helper: map[string]string{"a." + ext: imp + "function inner(y) { crypto.createHash(y); }\nfunction run() { inner(ALG); }\n"},
		apart:  map[string]string{"a." + ext: head + "import { ALG } from \"./other\";\ncrypto.createHash(ALG);\n"},
	}
}

func xfC(lang, ext string) xfCase {
	h := "#include <openssl/evp.h>\n#include \"consts.h\"\n"
	return xfCase{
		lang:   lang,
		shared: map[string]string{"consts.h": "#define ALG \"md5\"\n"},
		direct: map[string]string{"a." + ext: h + "void f(void) { EVP_get_digestbyname(ALG); }\n"},
		helper: map[string]string{"a." + ext: h + "void inner(const char *y) { EVP_get_digestbyname(y); }\nvoid run(void) { inner(ALG); }\n"},
		apart:  map[string]string{"a." + ext: "#include <openssl/evp.h>\nvoid f(void) { EVP_get_digestbyname(ALG); }\n"},
	}
}

func xfCases() []xfCase {
	const j = "import java.security.MessageDigest;\n"
	javaUse := func(ref string) map[string]string {
		return map[string]string{"A.java": j + "class A { void f() throws Exception { MessageDigest.getInstance(" + ref + "); } }\n"}
	}
	javaHelper := map[string]string{"A.java": j + "class A {\n static void inner(String y) throws Exception { MessageDigest.getInstance(y); }\n static void run() throws Exception { inner(C.ALG); }\n}\n"}
	const cs = "using System.Security.Cryptography;\n"
	const kt = "import java.security.MessageDigest\n"
	return []xfCase{
		{
			lang:   "python",
			shared: map[string]string{"consts.py": "ALG = \"md5\"\n"},
			direct: map[string]string{"a.py": "import hashlib\nfrom consts import ALG\nhashlib.new(ALG)\n"},
			helper: map[string]string{"a.py": "import hashlib\nfrom consts import ALG\ndef inner(y):\n    hashlib.new(y)\ndef run():\n    inner(ALG)\n"},
			apart:  map[string]string{"a.py": "import hashlib\nfrom other import ALG\nhashlib.new(ALG)\n"},
		},
		xfJS("javascript", "js", "const crypto = require(\"crypto\");\n"),
		xfJS("typescript", "ts", "import * as crypto from \"crypto\";\n"),
		{
			lang:   "java class",
			shared: map[string]string{"C.java": "class C { static final String ALG = \"MD5\"; }\n"},
			direct: javaUse("C.ALG"), helper: javaHelper, apart: javaUse("Other.ALG"),
		},
		{
			lang:   "java interface",
			shared: map[string]string{"C.java": "public interface C { String ALG = \"MD5\"; }\n"},
			direct: javaUse("C.ALG"), helper: javaHelper, apart: javaUse("Other.ALG"),
		},
		{
			lang:   "csharp",
			shared: map[string]string{"C.cs": "static class C { public const string Alg = \"MD5\"; }\n"},
			direct: map[string]string{"a.cs": cs + "class A { void F() { HashAlgorithm.Create(C.Alg); } }\n"},
			helper: map[string]string{"a.cs": cs + "class A {\n static void Inner(string y) { HashAlgorithm.Create(y); }\n static void Run() { Inner(C.Alg); }\n}\n"},
			apart:  map[string]string{"a.cs": cs + "class A { void F() { HashAlgorithm.Create(Other.Alg); } }\n"},
		},
		xfC("c", "c"),
		xfC("cpp", "cpp"),
		{
			lang:   "kotlin",
			shared: map[string]string{"C.kt": "object C { const val ALG = \"MD5\" }\n"},
			direct: map[string]string{"A.kt": kt + "fun f() { MessageDigest.getInstance(C.ALG) }\n"},
			helper: map[string]string{"A.kt": kt + "fun inner(y: String) { MessageDigest.getInstance(y) }\nfun run() { inner(C.ALG) }\n"},
			apart:  map[string]string{"A.kt": kt + "fun f() { MessageDigest.getInstance(Other.ALG) }\n"},
		},
		{
			lang:   "ruby",
			shared: map[string]string{"consts.rb": "ALG = \"MD5\"\n"},
			direct: map[string]string{"a.rb": "require \"openssl\"\nrequire_relative \"consts\"\nOpenSSL::Digest.new(ALG)\n"},
			helper: map[string]string{"a.rb": "require \"openssl\"\nrequire_relative \"consts\"\ndef inner(y)\n  OpenSSL::Digest.new(y)\nend\ninner(ALG)\n"},
			apart:  map[string]string{"a.rb": "require \"openssl\"\nOpenSSL::Digest.new(ALG)\n"},
		},
		{
			lang:   "php",
			shared: map[string]string{"consts.php": "<?php\nconst ALG = \"md5\";\n"},
			direct: map[string]string{"a.php": "<?php\nrequire_once \"consts.php\";\nhash(ALG, $x);\n"},
			helper: map[string]string{"a.php": "<?php\nrequire_once \"consts.php\";\nfunction inner($y) { hash($y, \"x\"); }\ninner(ALG);\n"},
			apart:  map[string]string{"a.php": "<?php\nhash(ALG, $x);\n"},
		},
	}
}

func TestLanguageCrossFile(t *testing.T) {
	t.Parallel()
	md5 := func(f finding.Finding) bool { return strings.Contains(f.Algorithm, "MD5") }
	for _, c := range xfCases() {
		for name, use := range map[string]map[string]string{"direct": c.direct, "helper": c.helper} {
			t.Run(c.lang+"/"+name, func(t *testing.T) {
				t.Parallel()
				files := maps.Clone(c.shared)
				maps.Copy(files, use)
				if fs := batch2Scan(t, files); !mxHas(fs, md5) {
					t.Errorf("the value from the other file was not followed: %s", mxBrief(fs))
				}
			})
		}
		t.Run(c.lang+"/not linked", func(t *testing.T) {
			t.Parallel()
			files := maps.Clone(c.shared)
			maps.Copy(files, c.apart)
			if fs := batch2Scan(t, files); mxHas(fs, md5) {
				t.Errorf("an unconnected definition was followed: %s", mxBrief(fs))
			}
		})
	}
}

// Go and Rust name a digest in code, not in a value, so the value carried
// across files is a key size.
func TestCrossFileKeySize(t *testing.T) {
	t.Parallel()
	const goHead = "package a\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n"
	const rsHead = "mod consts;\nuse consts::BITS;\nuse rsa::RsaPrivateKey;\n"
	goDef := map[string]string{"consts.go": "package a\nconst Bits = 1024\n"}
	rsDef := map[string]string{"consts.rs": "pub const BITS: usize = 1024;\n"}
	for name, c := range map[string]struct {
		shared    map[string]string
		file, use string
	}{
		"go/direct":   {goDef, "a.go", goHead + "func f() { rsa.GenerateKey(rand.Reader, Bits) }\n"},
		"go/helper":   {goDef, "a.go", goHead + "func inner(n int) { rsa.GenerateKey(rand.Reader, n) }\nfunc run() { inner(Bits) }\n"},
		"rust/direct": {rsDef, "main.rs", rsHead + "fn f() { RsaPrivateKey::new(&mut rng, BITS); }\n"},
		"rust/helper": {rsDef, "main.rs", rsHead + "fn inner(n: usize) { RsaPrivateKey::new(&mut rng, n); }\nfn run() { inner(BITS); }\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := maps.Clone(c.shared)
			files[c.file] = c.use
			fs := batch2Scan(t, files)
			if !mxHas(fs, func(f finding.Finding) bool { return f.KeyBits == 1024 }) {
				t.Errorf("the size from the other file was not followed: %s", mxBrief(fs))
			}
		})
	}
}
