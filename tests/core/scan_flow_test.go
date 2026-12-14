package core_test

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/scan"
)

// flowAnswers are the answers of a one-file repository, one per finding:
// "algorithm/bits", candidates joined by "|", or "unknown".
func flowAnswers(t *testing.T, kb *knowledge.KB, name, src string) []string {
	t.Helper()
	return answers(t, kb, name, src, scan.Options{NoSignals: true})
}

func flowAnswersWithLibraries(t *testing.T, kb *knowledge.KB, name, src string) []string {
	t.Helper()
	return answers(t, kb, name, src, scan.Options{NoSignals: true, Libraries: true})
}

func answers(t *testing.T, kb *knowledge.KB, name, src string, opts scan.Options) []string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), dir, kb, scan.DefaultReaders(), opts)
	if err != nil {
		t.Fatal(err)
	}
	one := func(alg string, bits int) string {
		if bits > 0 {
			return alg + "/" + strconv.Itoa(bits)
		}
		return alg
	}
	var out []string
	for _, f := range res.Document.Findings {
		switch f.Status {
		case finding.StatusResolved:
			out = append(out, one(f.Algorithm, f.KeyBits))
		case finding.StatusAmbiguous:
			var c []string
			for _, x := range f.Candidates {
				c = append(c, one(x.Algorithm, x.KeyBits))
			}
			sort.Strings(c)
			out = append(out, strings.Join(c, "|"))
		default:
			out = append(out, "unknown")
		}
	}
	sort.Strings(out)
	return out
}

// Values held in variables are followed; what cannot be read stays unknown and
// several possible values are listed, never picked between.
func TestVariableValues(t *testing.T) {
	t.Parallel()
	kb := resolveKB(t)
	java := func(body, rest string) string {
		return "import java.security.*;\nclass A {\n" + rest + "\n void run(boolean x) throws Exception {\n" + body + "\n }\n}\n"
	}
	digest := "\n MessageDigest.getInstance(v);"
	size := func(body string) string {
		return java(body+"\n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n g.initialize(n);", "")
	}
	py := func(body string) string { return "import hashlib\n" + body }
	tests := []struct {
		name, file, src string
		want            []string
	}{
		{"local", "A.java", java(` String v = "MD5";`+digest, ""), []string{"MD5"}},
		{"assigned after declaration", "A.java", java(` String v; v = "MD5";`+digest, ""), []string{"MD5"}},
		{"copied", "A.java", java(` String a = "MD5"; String v = a;`+digest, ""), []string{"MD5"}},
		{"two values", "A.java", java(` String v = "MD5"; if (x) { v = "SHA-256"; }`+digest, ""), []string{"MD5|SHA-256"}},
		{"overwritten by a call", "A.java", java(` String v = "MD5"; v = read();`+digest, ""), []string{"unknown"}},
		{"field", "A.java", java(digest, ` private String v = "MD5";`), []string{"MD5"}},
		{"field set by constructor", "A.java", java(` new A("MD5");`+digest, ` String v;
 A(String given) { this.v = given; }`), []string{"MD5"}},
		{"field set by unknown caller", "A.java", java(digest, ` String v;
 A(String given) { v = given; }`), []string{"unknown"}},
		{"local passed to a method", "A.java", java(` String v = "MD5"; help(v);`, ` void help(String a) throws Exception { MessageDigest.getInstance(a); }`), []string{"MD5"}},
		{"key size", "A.java", size(` int n = 1024;`), []string{"RSA/1024"}},
		{"key size changed in place", "A.java", size(` int n = 1024; n += 1024;`), []string{"RSA"}},
		{"two key sizes", "A.java", size(` int n = 1024; if (x) { n = 4096; }`), []string{"RSA/1024|RSA/4096"}},
		{"python same value twice", "a.py", py("v = 'md5'\nv = 'md5'\nhashlib.new(v)\n"), []string{"MD5"}},
		{"python two values", "a.py", py("def f(x):\n    v = 'md5'\n    if x:\n        v = 'sha1'\n    hashlib.new(v)\n"), []string{"MD5|SHA-1"}},
		{"python appended", "a.py", py("def f():\n    v = 'sha'\n    v += '1'\n    hashlib.new(v)\n"), []string{"unknown"}},
		{"python loop variable", "a.py", py("def f():\n    for v in names():\n        hashlib.new(v)\n"), []string{"unknown"}},
		{"python global rebound", "a.py", py("v = 'md5'\ndef g():\n    global v\n    v = read()\ndef f():\n    hashlib.new(v)\n"), []string{"unknown"}},
		{"go local", "a.go", "package p\nimport (\n\"crypto/rand\"\n\"crypto/rsa\"\n)\nfunc f() { n := 1024; rsa.GenerateKey(rand.Reader, n) }\n", []string{"RSA/1024"}},
		{"go address taken", "a.go", "package p\nimport (\n\"crypto/rand\"\n\"crypto/rsa\"\n\"flag\"\n)\nfunc f() { n := 1024; flag.IntVar(&n, \"b\", 0, \"\"); rsa.GenerateKey(rand.Reader, n) }\n", []string{"RSA"}},
		{"javascript let value", "a.js", "const crypto = require('crypto');\nfunction f() { let algorithm = 'md5'; crypto.createHash(algorithm); }\n", []string{"MD5"}},
		{"javascript changed value", "a.js", "const crypto = require('crypto');\nfunction f() { let algorithm = 'md5'; algorithm = choose(); crypto.createHash(algorithm); }\n", []string{"unknown"}},
		{"typescript let value", "a.ts", "import { createHash } from 'crypto';\nfunction f() { let algorithm = 'sha256'; createHash(algorithm); }\n", []string{"SHA-256"}},
		{"c variable", "a.c", "#include <openssl/evp.h>\nvoid f() { char *algorithm = \"md5\"; EVP_get_digestbyname(algorithm); }\n", []string{"MD5"}},
		{"c reassigned", "a.c", "#include <openssl/evp.h>\nvoid f() { char *algorithm = \"md5\"; algorithm = choose(); EVP_get_digestbyname(algorithm); }\n", []string{"unknown"}},
		{"cpp variable", "a.cpp", "#include <openssl/evp.h>\nvoid f() { auto algorithm = \"sha256\"; EVP_get_digestbyname(algorithm); }\n", []string{"SHA-256"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := flowAnswers(t, kb, tc.file, tc.src)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("got %v, want %v\n%s", got, tc.want, tc.src)
			}
		})
	}
}
