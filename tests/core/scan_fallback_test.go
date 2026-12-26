package core_test

import (
	"context"
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
)

// A call whose argument is missing or unreadable is reported as the library
// default, as the family or as unknown. It is never reported as a variant the
// code does not state.
func TestUnstatedArgumentsAreNotGuessed(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	readers := scan.DefaultReaders()

	for _, tc := range []struct {
		name, lang, code string
		algorithm        string // empty: the status must be unknown
	}{
		{"default applies", "python", "import argon2\nargon2.PasswordHasher()\n", "Argon2id"},
		{"stated type", "python", "import argon2\nargon2.PasswordHasher(type=argon2.Type.ID)\n", "Argon2id"},
		{"unreadable type", "python", "import argon2\nargon2.PasswordHasher(type=kind)\n", "Argon2"},
		{"size not read", "python", "from Crypto.Hash import keccak\nkeccak.new(digest_bytes=32)\n", ""},
		{"unlisted generator", "java", "class C { void f() { java.security.SecureRandom.getInstance(\"SHA1PRNG\"); } }", "Java-SecureRandom"},
		{"unlisted group", "javascript", "const crypto = require('crypto');\ncrypto.getDiffieHellman('modp1');\n", "DH"},
		{"CNG wide string", "c", "void f() { BCryptOpenAlgorithmProvider(&h, L\"DUALECRNG\", NULL, 0); }", "Dual_EC_DRBG"},
		{"variable named like an algorithm", "c", "void f(LPCWSTR md5) { BCryptOpenAlgorithmProvider(&h, md5, NULL, 0); }", ""},
		{"enum without using", "csharp", "class C { void F() { MLKem.GenerateKey(MLKemAlgorithm.MLKem768); } }", "ML-KEM"},
		{"extended nonce keeps its name", "go", "package p\nimport \"golang.org/x/crypto/chacha20poly1305\"\nfunc f(k []byte) { chacha20poly1305.NewX(k) }\n", "XChaCha20-Poly1305"},
	} {
		obs, err := readers.Read(context.Background(), observe.File{Path: "sample", Lang: tc.lang, Content: []byte(tc.code)})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range engine.MatchFile(obs, "normal") {
			if f.Role == "" || string(f.Evidence) == "mentioned" { // imports are not the subject
				continue
			}
			if string(f.Status) == "unknown" {
				got = append(got, "")
			} else {
				got = append(got, f.Algorithm)
			}
		}
		if len(got) != 1 || got[0] != tc.algorithm {
			t.Errorf("%s: got [%s], want [%s]", tc.name, strings.Join(got, ", "), tc.algorithm)
		}
	}
}
