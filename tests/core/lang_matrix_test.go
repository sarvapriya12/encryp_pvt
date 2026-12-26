package core_test

// Language matrix: the same behaviour checked in every language. An empty
// snippet means the case cannot be written in that language.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

const matrixCanary = "Zz9CANARY"

type matrixLang struct {
	name, file string

	direct, named, element, ternary string // a weak hash in four positions
	helper1, helper2                string // the hash name passes through helpers
	ranking                         string // security-named function and a generic one
	cipher, rsa, tlsOff             string
	secretAlg, secretURL, safe      string

	// helperBits, when set, is the key size the helper cases must report
	// (for a language with no hash-by-name API).
	helperBits int
}

const (
	mxJS = "const crypto = require(\"crypto\");\n"
	mxTS = "import * as crypto from \"crypto\";\n"
	mxJV = "import java.security.MessageDigest;\n"
	mxCS = "using System.Security.Cryptography;\n"
	mxC  = "#include <openssl/evp.h>\n#include <openssl/md5.h>\n#include <openssl/ssl.h>\n#include <openssl/rsa.h>\n"
	mxRS = "use md5::{Md5, Digest};\n"
	mxRB = "require \"digest\"\nrequire \"openssl\"\n"
)

func jsLike(name, file, head string) matrixLang {
	return matrixLang{
		name: name, file: file,
		direct:    head + "function f(d) { return crypto.createHash(\"md5\"); }\n",
		named:     head + "const o = {\n  h: crypto.createHash(\"md5\"),\n};\n",
		element:   head + "const a = [crypto.createHash(\"md5\")];\n",
		ternary:   head + "function f(d) { return d ? crypto.createHash(\"md5\") : null; }\n",
		helper1:   head + "function inner(y) { crypto.createHash(y); }\nfunction run() { inner(\"md5\"); }\n",
		helper2:   head + "function inner(x, y) { crypto.createHash(x); crypto.createHash(y); }\nfunction outer(a) { inner(a, \"md5\"); }\nfunction run() { outer(\"sha256\"); }\n",
		ranking:   head + "function hashPassword(p) { return crypto.createHash(\"md5\"); }\nfunction helper(p) { return crypto.createHash(\"md5\"); }\n",
		cipher:    head + "function f(k) { return crypto.createCipheriv(\"des-ecb\", k, null); }\n",
		rsa:       head + "function f() { return crypto.generateKeyPairSync(\"rsa\", { modulusLength: 2048 }); }\n",
		tlsOff:    "const https = require(\"https\");\nconst agent = new https.Agent({ rejectUnauthorized: false });\n",
		secretAlg: head + "crypto.createHash(\"" + matrixCanary + "\");\n",
		secretURL: "fetch(\"http://api.corp.net/hooks/" + matrixCanary + "\");\n",
		safe:      head + "// md5 is not used here\nfunction f(d) { const md5Note = \"use md5 here\"; return [crypto.createHash(\"sha256\"), md5Note]; }\n",
	}
}

func cLike(name, file string) matrixLang {
	return matrixLang{
		name: name, file: file,
		direct:    mxC + "void f(unsigned char *d, unsigned char *o) { MD5(d, 1, o); }\n",
		named:     mxC + "void f(void) { struct S s = { .h = EVP_md5() }; }\n",
		element:   mxC + "void f(void) { const EVP_MD *a[] = { EVP_md5() }; }\n",
		ternary:   mxC + "void f(int x) { const EVP_MD *m = x ? EVP_md5() : 0; }\n",
		helper1:   mxC + "void inner(const char *y) { EVP_get_digestbyname(y); }\nvoid run(void) { inner(\"md5\"); }\n",
		helper2:   mxC + "void inner(const char *x, const char *y) { EVP_get_digestbyname(x); EVP_get_digestbyname(y); }\nvoid outer(const char *a) { inner(a, \"md5\"); }\nvoid run(void) { outer(\"sha256\"); }\n",
		ranking:   mxC + "void hash_password(unsigned char *d, unsigned char *o) { MD5(d, 1, o); }\nvoid helper(unsigned char *d, unsigned char *o) { MD5(d, 1, o); }\n",
		cipher:    mxC + "void f(void) { const EVP_CIPHER *c = EVP_des_ecb(); }\n",
		rsa:       mxC + "void f(RSA *r, BIGNUM *e) { RSA_generate_key_ex(r, 2048, e, NULL); }\n",
		tlsOff:    mxC + "void f(SSL_CTX *ctx) { SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); }\n",
		secretAlg: mxC + "void f(void) { EVP_get_digestbyname(\"" + matrixCanary + "\"); }\n",
		secretURL: "#include <curl/curl.h>\nvoid f(CURL *c) { curl_easy_setopt(c, CURLOPT_URL, \"http://api.corp.net/hooks/" + matrixCanary + "\"); }\n",
		safe:      mxC + "/* MD5 is not used here */\nvoid f(void) { const char *note = \"use md5 here\"; const EVP_MD *m = EVP_sha256(); }\n",
	}
}

var matrixLangs = []matrixLang{
	{
		name: "python", file: "a.py",
		direct:    "import hashlib\ndef f(d):\n    return hashlib.md5(d)\n",
		named:     "import hashlib\ndef f(d):\n    return {\"h\": hashlib.md5(d)}\n",
		element:   "import hashlib\ndef f(d):\n    return [hashlib.md5(d)]\n",
		ternary:   "import hashlib\ndef f(d):\n    return hashlib.md5(d) if d else None\n",
		helper1:   "import hashlib\ndef inner(y):\n    hashlib.new(y)\ndef run():\n    inner(\"md5\")\n",
		helper2:   "import hashlib\ndef inner(x, y):\n    hashlib.new(x)\n    hashlib.new(y)\ndef outer(a):\n    inner(a, \"md5\")\ndef run():\n    outer(\"sha256\")\n",
		ranking:   "import hashlib\ndef hash_password(p):\n    return hashlib.md5(p)\ndef helper(p):\n    return hashlib.md5(p)\n",
		cipher:    "from Crypto.Cipher import AES\ndef f(k):\n    return AES.new(k, AES.MODE_ECB)\n",
		rsa:       "from cryptography.hazmat.primitives.asymmetric import rsa\ndef f():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
		tlsOff:    "import requests\ndef f(u):\n    return requests.get(u, verify=False)\n",
		secretAlg: "import hashlib\nhashlib.new(\"" + matrixCanary + "\")\n",
		secretURL: "import requests\nrequests.get(\"http://api.corp.net/hooks/" + matrixCanary + "\")\n",
		safe:      "import hashlib\n# md5 is not used here\ndef f(d):\n    md5_note = \"use md5 here\"\n    return hashlib.sha256(d), md5_note\n",
	},
	jsLike("javascript", "a.js", mxJS),
	jsLike("typescript", "a.ts", mxTS),
	{
		name: "java", file: "A.java",
		direct:    mxJV + "class A { Object f() throws Exception { return MessageDigest.getInstance(\"MD5\"); } }\n",
		named:     mxJV + "class A { Object f() throws Exception { return java.util.Map.of(\"h\", MessageDigest.getInstance(\"MD5\")); } }\n",
		element:   mxJV + "class A { Object f() throws Exception { return new Object[] { MessageDigest.getInstance(\"MD5\") }; } }\n",
		ternary:   mxJV + "class A { Object f(boolean d) throws Exception { return d ? MessageDigest.getInstance(\"MD5\") : null; } }\n",
		helper1:   mxJV + "class A {\n static void inner(String y) throws Exception { MessageDigest.getInstance(y); }\n static void run() throws Exception { inner(\"MD5\"); }\n}\n",
		helper2:   mxJV + "class A {\n static void inner(String x, String y) throws Exception { MessageDigest.getInstance(x); MessageDigest.getInstance(y); }\n static void outer(String a) throws Exception { inner(a, \"MD5\"); }\n static void run() throws Exception { outer(\"SHA-256\"); }\n}\n",
		ranking:   mxJV + "class A {\n Object hashPassword() throws Exception { return MessageDigest.getInstance(\"MD5\"); }\n Object helper() throws Exception { return MessageDigest.getInstance(\"MD5\"); }\n}\n",
		cipher:    "import javax.crypto.Cipher;\nclass A { Object f() throws Exception { return Cipher.getInstance(\"AES/ECB/PKCS5Padding\"); } }\n",
		rsa:       "import java.security.KeyPairGenerator;\nclass A { void f() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(2048); } }\n",
		tlsOff:    "import javax.net.ssl.HttpsURLConnection;\nclass A { void f() { HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true); } }\n",
		secretAlg: mxJV + "class A { void f() throws Exception { MessageDigest.getInstance(\"" + matrixCanary + "\"); } }\n",
		secretURL: "class A { void f() throws Exception { new java.net.URL(\"http://api.corp.net/hooks/" + matrixCanary + "\"); } }\n",
		safe:      mxJV + "class A {\n // MD5 is not used here\n Object f() throws Exception { String md5Note = \"use md5 here\"; return MessageDigest.getInstance(\"SHA-256\"); }\n}\n",
	},
	{
		name: "go", file: "a.go", helperBits: 1024,
		direct:    "package a\nimport \"crypto/md5\"\nfunc f(d []byte) { md5.Sum(d) }\n",
		named:     "package a\nimport \"crypto/md5\"\nvar m = map[string]any{\"h\": md5.New()}\n",
		element:   "package a\nimport \"crypto/md5\"\nvar a = []any{md5.New()}\n",
		helper1:   "package a\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\nfunc inner(n int) { rsa.GenerateKey(rand.Reader, n) }\nfunc run() { inner(1024) }\n",
		helper2:   "package a\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\nfunc inner(x, y int) { rsa.GenerateKey(rand.Reader, x); rsa.GenerateKey(rand.Reader, y) }\nfunc outer(a int) { inner(a, 1024) }\nfunc run() { outer(4096) }\n",
		ranking:   "package a\nimport \"crypto/md5\"\nfunc hashPassword(p []byte) { md5.Sum(p) }\nfunc helper(p []byte) { md5.Sum(p) }\n",
		cipher:    "package a\nimport \"crypto/des\"\nfunc f(k []byte) { des.NewCipher(k) }\n",
		rsa:       "package a\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\nfunc f() { rsa.GenerateKey(rand.Reader, 2048) }\n",
		tlsOff:    "package a\nimport \"crypto/tls\"\nvar c = &tls.Config{InsecureSkipVerify: true}\n",
		secretURL: "package a\nimport \"net/http\"\nfunc f() { http.Get(\"http://api.corp.net/hooks/" + matrixCanary + "\") }\n",
		safe:      "package a\nimport \"crypto/sha256\"\n// MD5 is not used here\nfunc f(d []byte) { md5Note := \"use md5 here\"; _ = md5Note; sha256.Sum256(d) }\n",
	},
	{
		name: "csharp", file: "a.cs",
		direct:    mxCS + "class A { object F() { return MD5.Create(); } }\n",
		named:     mxCS + "class A { object F() { return new X { H = MD5.Create() }; } }\n",
		element:   mxCS + "class A { object F() { return new object[] { MD5.Create() }; } }\n",
		ternary:   mxCS + "class A { object F(bool d) { return d ? MD5.Create() : null; } }\n",
		helper1:   mxCS + "class A {\n static void Inner(string y) { HashAlgorithm.Create(y); }\n static void Run() { Inner(\"MD5\"); }\n}\n",
		helper2:   mxCS + "class A {\n static void Inner(string x, string y) { HashAlgorithm.Create(x); HashAlgorithm.Create(y); }\n static void Outer(string a) { Inner(a, \"MD5\"); }\n static void Run() { Outer(\"SHA256\"); }\n}\n",
		ranking:   mxCS + "class A {\n object HashPassword() { return MD5.Create(); }\n object Helper() { return MD5.Create(); }\n}\n",
		cipher:    mxCS + "class A { object F() { return DES.Create(); } }\n",
		rsa:       mxCS + "class A { object F() { return RSA.Create(2048); } }\n",
		tlsOff:    "using System.Net.Http;\nclass A { void F() { var h = new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => true }; } }\n",
		secretAlg: mxCS + "class A { void F() { HashAlgorithm.Create(\"" + matrixCanary + "\"); } }\n",
		secretURL: "using System.Net.Http;\nclass A { void F() { new HttpClient().GetAsync(\"http://api.corp.net/hooks/" + matrixCanary + "\"); } }\n",
		safe:      mxCS + "class A {\n // MD5 is not used here\n object F() { var md5Note = \"use md5 here\"; return SHA256.Create(); }\n}\n",
	},
	cLike("c", "a.c"),
	cLike("cpp", "a.cpp"),
	{
		name: "rust", file: "a.rs",
		direct:  mxRS + "fn f() { let h = Md5::new(); }\n",
		named:   mxRS + "fn f() { let s = S { h: Md5::new() }; }\n",
		element: mxRS + "fn f() { let a = [Md5::new()]; }\n",
		ternary: mxRS + "fn f(x: bool) { let h = if x { Some(Md5::new()) } else { None }; }\n",
		cipher:  "use openssl::symm::Cipher;\nfn f() { let c = Cipher::des_ecb(); }\n",
		rsa:     "use rsa::RsaPrivateKey;\nfn f() { let k = RsaPrivateKey::new(&mut rng, 2048); }\n",
		tlsOff:  "fn f() { let c = reqwest::Client::builder().danger_accept_invalid_certs(true); }\n",
		safe:    "use sha2::{Sha256, Digest};\n// MD5 is not used here\nfn f() { let md5_note = \"use md5 here\"; let h = Sha256::new(); }\n",
	},
	{
		name: "ruby", file: "a.rb",
		direct:    mxRB + "Digest::MD5.hexdigest(x)\n",
		named:     mxRB + "d = { h: Digest::MD5.hexdigest(x) }\n",
		element:   mxRB + "d = [Digest::MD5.hexdigest(x)]\n",
		ternary:   mxRB + "d = x ? Digest::MD5.hexdigest(x) : nil\n",
		helper1:   mxRB + "def inner(y)\n  OpenSSL::Digest.new(y)\nend\ninner(\"MD5\")\n",
		cipher:    mxRB + "OpenSSL::Cipher.new(\"des-ecb\")\n",
		rsa:       mxRB + "OpenSSL::PKey::RSA.new(2048)\n",
		tlsOff:    "require \"net/http\"\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n",
		secretAlg: mxRB + "OpenSSL::Digest.new(\"" + matrixCanary + "\")\n",
		safe:      mxRB + "# MD5 is not used here\nmd5_note = \"use md5 here\"\nDigest::SHA256.hexdigest(x)\n",
	},
	{
		name: "php", file: "a.php",
		direct:  "<?php\nmd5($x);\n",
		named:   "<?php\n$d = [\"h\" => md5($x)];\n",
		element: "<?php\n$d = [md5($x)];\n",
		ternary: "<?php\n$d = $x ? md5($x) : null;\n",
		cipher:  "<?php\nopenssl_encrypt($d, \"des-ecb\", $k);\n",
		rsa:     "<?php\nopenssl_pkey_new([\"private_key_bits\" => 2048, \"private_key_type\" => OPENSSL_KEYTYPE_RSA]);\n",
		tlsOff:  "<?php\ncurl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);\n",
		safe:    "<?php\n// md5 is not used here\n$md5_note = \"use md5 here\";\nhash(\"sha256\", $x);\n",
	},
	{
		name: "kotlin", file: "a.kt",
		direct:    mxKT + "fun f() { MessageDigest.getInstance(\"MD5\") }\n",
		named:     mxKT + "fun f() { val m = mapOf(\"h\" to MessageDigest.getInstance(\"MD5\")) }\n",
		element:   mxKT + "fun f() { val l = listOf(MessageDigest.getInstance(\"MD5\")) }\n",
		ternary:   mxKT + "fun f(x: Boolean) { val h = if (x) MessageDigest.getInstance(\"MD5\") else null }\n",
		cipher:    "import javax.crypto.Cipher\nfun f() { Cipher.getInstance(\"DES/ECB/PKCS5Padding\") }\n",
		rsa:       "import java.security.KeyPairGenerator\nfun f() { val g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(2048) }\n",
		tlsOff:    "import javax.net.ssl.HttpsURLConnection\nfun f() { HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true } }\n",
		secretAlg: mxKT + "fun f() { MessageDigest.getInstance(\"" + matrixCanary + "\") }\n",
		safe:      mxKT + "// MD5 is not used here\nfun f() { val md5Note = \"use md5 here\"; MessageDigest.getInstance(\"SHA-256\") }\n",
	},
}

const mxKT = "import java.security.MessageDigest\n"

func matrixScan(t *testing.T, file, src string) []finding.Finding {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatal(err)
	}
	// Ranking is applied after the scan, as the command does.
	advise.Apply(resolveKB(t), res.Document.Findings, advise.Options{Profile: "nist"})
	return res.Document.Findings
}

func mxBrief(fs []finding.Finding) string {
	var b []string
	for _, f := range fs {
		b = append(b, f.Rule+"|"+f.Algorithm+"|"+f.Severity+"|"+f.Status+"|"+strings.Join(f.Flags, ","))
	}
	return "[" + strings.Join(b, "; ") + "]"
}

func mxHas(fs []finding.Finding, ok func(finding.Finding) bool) bool {
	return slices.ContainsFunc(fs, ok)
}

func mxAlg(sub string) func(finding.Finding) bool {
	return func(f finding.Finding) bool { return strings.Contains(f.Algorithm, sub) }
}

func TestLanguageMatrix(t *testing.T) {
	t.Parallel()
	type check struct {
		name string
		src  func(matrixLang) string
		run  func(*testing.T, matrixLang, []finding.Finding)
	}
	weakHash := func(t *testing.T, _ matrixLang, fs []finding.Finding) {
		if !mxHas(fs, mxAlg("MD5")) || scan.FailOn(fs, scan.FailWeak) == 0 {
			t.Errorf("want MD5 failing the weak gate, got %s", mxBrief(fs))
		}
	}
	helper := func(t *testing.T, l matrixLang, fs []finding.Finding) {
		if l.helperBits == 0 {
			weakHash(t, l, fs)
			return
		}
		if !mxHas(fs, func(f finding.Finding) bool { return f.KeyBits == l.helperBits }) {
			t.Errorf("want a %d-bit key through the helper, got %s", l.helperBits, mxBrief(fs))
		}
	}
	noCanary := func(t *testing.T, _ matrixLang, fs []finding.Finding) {
		b, err := json.Marshal(fs)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), matrixCanary) {
			t.Errorf("a string from the source is copied into the report: %s", b)
		}
	}
	checks := []check{
		{"direct", func(l matrixLang) string { return l.direct }, weakHash},
		{"named-value", func(l matrixLang) string { return l.named }, weakHash},
		{"list-element", func(l matrixLang) string { return l.element }, weakHash},
		{"ternary", func(l matrixLang) string { return l.ternary }, weakHash},
		{"helper-one-level", func(l matrixLang) string { return l.helper1 }, helper},
		{"helper-two-levels", func(l matrixLang) string { return l.helper2 }, helper},
		{"security-name-not-ranked-lower", func(l matrixLang) string { return l.ranking }, func(t *testing.T, _ matrixLang, fs []finding.Finding) {
			var named, generic string
			for _, f := range fs {
				if !strings.Contains(f.Algorithm, "MD5") {
					continue
				}
				if strings.Contains(strings.ToLower(f.Function), "password") {
					named = f.Severity
				} else {
					generic = f.Severity
				}
			}
			if named == "" || generic == "" || advise.Rank(named) > advise.Rank(generic) {
				t.Errorf("security-named function ranked %q, generic %q: %s", named, generic, mxBrief(fs))
			}
		}},
		{"weak-cipher", func(l matrixLang) string { return l.cipher }, func(t *testing.T, _ matrixLang, fs []finding.Finding) {
			if scan.FailOn(fs, scan.FailWeak) == 0 {
				t.Errorf("weak cipher or mode does not fail the weak gate: %s", mxBrief(fs))
			}
		}},
		{"rsa-quantum", func(l matrixLang) string { return l.rsa }, func(t *testing.T, _ matrixLang, fs []finding.Finding) {
			if !mxHas(fs, mxAlg("RSA")) || scan.FailOn(fs, scan.FailQuantum) == 0 {
				t.Errorf("RSA does not fail the quantum gate: %s", mxBrief(fs))
			}
		}},
		{"tls-check-disabled", func(l matrixLang) string { return l.tlsOff }, func(t *testing.T, _ matrixLang, fs []finding.Finding) {
			if !mxHas(fs, func(f finding.Finding) bool { return slices.Contains(f.Flags, "insecure-config") }) {
				t.Errorf("disabled TLS verification not reported: %s", mxBrief(fs))
			}
		}},
		{"no-secret-in-unknown-name", func(l matrixLang) string { return l.secretAlg }, noCanary},
		{"no-secret-in-url-path", func(l matrixLang) string { return l.secretURL }, noCanary},
		{"safe-code-stays-clean", func(l matrixLang) string { return l.safe }, func(t *testing.T, _ matrixLang, fs []finding.Finding) {
			if mxHas(fs, func(f finding.Finding) bool {
				return strings.Contains(f.Algorithm, "MD5") || slices.Contains(f.Flags, "weak")
			}) {
				t.Errorf("safe code reported as weak: %s", mxBrief(fs))
			}
		}},
	}
	for _, l := range matrixLangs {
		for _, c := range checks {
			src := c.src(l)
			if src == "" {
				continue
			}
			t.Run(l.name+"/"+c.name, func(t *testing.T) {
				t.Parallel()
				c.run(t, l, matrixScan(t, l.file, src))
			})
		}
	}
}

// A file over the default size limit is skipped, counted and listed.
func TestDefaultSizeLimit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	big := "import hashlib\n" + strings.Repeat("# padding padding padding padding\n", 40000) + "hashlib.md5(b'x')\n"
	if err := os.WriteFile(filepath.Join(dir, "big.py"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Skipped[walk.SkipTooLarge] != 1 {
		t.Fatalf("big file not counted as too large: %v", res.Stats.Skipped)
	}
	b, _ := json.Marshal(res.Document)
	if !strings.Contains(string(b), "big.py") {
		t.Errorf("the skipped file is not named in the report: %s", b)
	}
	lifted, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff, MaxFileSize: -1}})
	if err != nil {
		t.Fatal(err)
	}
	if !mxHas(lifted.Document.Findings, mxAlg("MD5")) {
		t.Errorf("--max-size -1 does not read the big file")
	}
}

// A file with very many keys under the size limit must not take quadratic time.
func TestManyKeysFinishQuickly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("{\n")
	for i := 0; b.Len() < 1_000_000; i++ {
		b.WriteString("\"k")
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteString("\":1,\n")
	}
	b.WriteString("\"z\":1}\n")
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("a 1 MB settings file took %s", d)
	}
}
