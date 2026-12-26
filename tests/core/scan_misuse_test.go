package core_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"encrypinv/internal/core/scan"
)

// misuseRules scans one file and returns the rules of the misuse signals, and
// the whole document as JSON.
func misuseRules(t *testing.T, name, src string) ([]string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(res.Document)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, f := range res.Document.Findings {
		for _, r := range []string{"hard-coded-key", "hard-coded-password", "static-iv", "static-salt", "predictable-seed",
			"trust-all-certificates", "hostname-check-bypass"} {
			if f.Rule == r {
				set[r] = true
			}
		}
	}
	var out []string
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out, string(b)
}

// Keys, passwords, IVs, salts and seeds written in the source are reported as
// candidates; values that come from elsewhere are not; no value is printed.
func TestMisuse(t *testing.T) {
	t.Parallel()
	const secret = "s3cr3t-do-not-print"
	java := func(body string) string {
		return "import javax.crypto.spec.*;\nimport java.security.*;\nclass A {\n void f(byte[] in, char[] pw, SecureRandom r, KeyStore ks, java.io.InputStream s) throws Exception {\n " + body + "\n }\n}\n"
	}
	node := func(body string) string {
		return "const crypto = require('crypto');\nconst jwt = require('jsonwebtoken');\nfunction f(k, iv) {\n  " + body + "\n}\n"
	}
	goSrc := func(body string) string {
		return "package p\nimport (\n\"crypto/aes\"\n\"crypto/cipher\"\n\"crypto/rand\"\n)\nfunc f(k []byte, b cipher.Block) {\n" + body + "\n}\n"
	}
	py := func(body string) string {
		return "import hashlib, os\nfrom Crypto.Cipher import AES\ndef f(k, pw):\n    " + body + "\n"
	}
	trust := func(body string) string {
		return "import javax.net.ssl.*;\nimport java.security.cert.*;\nclass T implements X509TrustManager {\n public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {" + body + "}\n}\n"
	}
	tests := []struct {
		name, file, src string
		want            []string
	}{
		{"literal key", "A.java", java(`new SecretKeySpec("` + secret + `".getBytes(), "AES");`), []string{"hard-coded-key"}},
		{"key through two variables", "A.java", java(`String a = "` + secret + `"; byte[] k = a.getBytes("UTF-8"); new SecretKeySpec(k, "AES");`), []string{"hard-coded-key"}},
		{"literal key resized", "A.java", java(`byte[] k = "` + secret + `".getBytes(); k = java.util.Arrays.copyOf(k, 16); new SecretKeySpec(k, "AES");`), []string{"hard-coded-key"}},
		{"caller's key resized", "A.java", java(`byte[] k = in; k = java.util.Arrays.copyOf(k, 16); new SecretKeySpec(k, "AES");`), nil},
		{"only a resize", "A.java", java(`byte[] k; k = java.util.Arrays.copyOf(k, 16); new SecretKeySpec(k, "AES");`), nil},
		{"key from the caller", "A.java", java(`new SecretKeySpec(in, "AES");`), nil},
		{"random bytes", "A.java", java(`byte[] v = new byte[16]; r.nextBytes(v); new IvParameterSpec(v);`), nil},
		{"literal array then randomised", "A.java", java(`byte[] v = {1,2}; r.nextBytes(v); new IvParameterSpec(v);`), nil},
		{"literal iv", "A.java", java(`byte[] v = {1,2}; new IvParameterSpec(v);`), []string{"static-iv"}},
		{"password and salt", "A.java", java(`new PBEKeySpec("` + secret + `".toCharArray(), new byte[]{1,2,3}, 100000, 256);`), []string{"hard-coded-password", "static-salt"}},
		{"keystore password", "A.java", java(`ks.load(s, "` + secret + `".toCharArray()); ks.load(null, null);`), []string{"hard-coded-password"}},
		{"seed", "A.java", java(`new SecureRandom(new byte[]{1});`), []string{"predictable-seed"}},
		{"unseeded", "A.java", java(`new SecureRandom();`), nil},
		{"python key and salt", "a.py", py(`AES.new(b"` + secret + `", AES.MODE_ECB); hashlib.pbkdf2_hmac("sha256", pw, b"` + secret + `", 100000)`), []string{"hard-coded-key", "static-salt"}},
		{"python key from outside", "a.py", py(`AES.new(os.environb[b"K"], AES.MODE_ECB); AES.new(k, AES.MODE_ECB)`), nil},
		{"go key and iv", "a.go", goSrc("key := []byte(\"" + secret + "\")\naes.NewCipher(key)\niv := []byte{1,2}\ncipher.NewCTR(b, iv)"), []string{"hard-coded-key", "static-iv"}},
		{"go random iv", "a.go", goSrc("iv := make([]byte, 16)\nrand.Read(iv)\ncipher.NewCTR(b, iv)\naes.NewCipher(k)"), nil},
		{"node key in a const", "a.js", node("const key = Buffer.from('" + secret + "');\n  crypto.createCipheriv('aes-128-cbc', key, iv);"), []string{"hard-coded-key"}},
		{"node token secret", "a.js", node("jwt.sign({}, '" + secret + "');"), []string{"hard-coded-key"}},
		{"node secret from env", "a.js", node("let key = '" + secret + "';\n  key = process.env.KEY;\n  jwt.sign({}, key);\n  crypto.createHmac('sha256', k);"), nil},
		{"empty server check", "T.java", trust(""), []string{"trust-all-certificates"}},
		{"server check that checks", "T.java", trust("inner.checkServerTrusted(c, a);"), nil},
		{"server check that rejects", "T.java", trust("throw new CertificateException();"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, doc := misuseRules(t, tc.file, tc.src)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("got %v, want %v\n%s", got, tc.want, tc.src)
			}
			if strings.Contains(doc, secret) {
				t.Errorf("the findings contain the secret value:\n%s", doc)
			}
		})
	}
}
