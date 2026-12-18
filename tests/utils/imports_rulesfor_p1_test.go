package utils_test

import (
	"testing"

	"encrypinv/internal/core/imports"
	"encrypinv/internal/core/observe"
)

func TestImportRulesForP1(t *testing.T) {
	t.Parallel()
	cases := []struct {
		id   int
		lang string
		sym  string
		val  string
		want string
	}{
		// Go (14)
		{1, "go", "crypto/sha256", "", "sha256"},
		{2, "go", "github.com/pkg/errors", "", "errors"},
		{3, "go", "github.com/btcsuite/btcd/btcec/v2", "", "btcec"},
		{4, "go", "github.com/btcsuite/btcd/btcec/v2", "btcec", "btcec"},
		{5, "go", "github.com/go-chi/chi/v5", ".", "chi"},
		{6, "go", "crypto/sha512", "_", "sha512"},
		{7, "go", "crypto/aes", ".", "aes"},
		{8, "go", "golang.org/x/crypto/chacha20poly1305", "cc20", "cc20"},
		{9, "go", "gopkg.in/yaml.v3", "", "yaml"},
		{10, "go", "example.com/pkg/v0", "", "pkg"},
		{11, "go", "example.com/pkg/v2/sub", "", "sub"},
		{12, "go", "example.com/pkg/v+1", "", "pkg"},
		{13, "go", "example.com/pkg/v-1", "", "pkg"},
		{14, "go", "v2", "", "v2"},

		// Python (11)
		{15, "python", "hashlib", "", "hashlib"},
		{16, "python", "os.path", "", "path"},
		{17, "python", "cryptography.hazmat.primitives.hashes", "h", "h"},
		{18, "python", "Crypto.Cipher.AES", "", "AES"},
		{19, "python", "Crypto.Hash.SHA256", "s256", "s256"},
		{20, "python", ".utils", "", "utils"},
		{21, "python", "..crypto.aes", "", "aes"},
		{22, "python", "...core.hash", "h", "h"},
		{23, "python", "Crypto.Cipher.*", "", "Cipher"},
		{24, "python", ".*", "", ""},
		{25, "python", "pkg.v2", "", "v2"},

		// Java (8)
		{26, "java", "javax.crypto.Cipher", "", "Cipher"},
		{27, "java", "javax.crypto.*", "", "crypto"},
		{28, "java", "java.security.MessageDigest.getInstance", "", "getInstance"},
		{29, "java", "java.security.spec.*", "", "spec"},
		{30, "java", "org.bouncycastle.jce.provider.BouncyCastleProvider", "", "BouncyCastleProvider"},
		{31, "java", "com.example.v2", "", "v2"},
		{32, "java", "com.example.v2.*", "", "v2"},
		{33, "java", "java.util.*", "", "util"},

		// JavaScript / TypeScript (15)
		{34, "javascript", "crypto", "", "crypto"},
		{35, "javascript", "node:crypto", "", "crypto"},
		{36, "javascript", "node:fs/promises", "", "promises"},
		{37, "javascript", "node:crypto.createHash", "", "createHash"},
		{38, "javascript", "node:crypto.createHash", "ch", "ch"},
		{39, "typescript", "@noble/hashes/sha256", "", "sha256"},
		{40, "typescript", "@noble/ciphers/aes", "aes", "aes"},
		{41, "javascript", "@a/b", "", "b"},
		{42, "javascript", "@a/b", "ns", "ns"},
		{43, "javascript", "@a/b.foo", "", "foo"},
		{44, "javascript", "crypto", "c", "c"},
		{45, "javascript", "@scope/pkg.createHmac", "hmac", "hmac"},
		{46, "javascript", "some-lib/v2", "", "v2"},
		{47, "typescript", "@org/pkg/v2", "", "v2"},
		{48, "javascript", "./utils/v2", "", "v2"},

		// Rust (10)
		{49, "rust", "crypto", "mod", ""},
		{50, "rust", "std::collections::HashMap", "", "HashMap"},
		{51, "rust", "a::b::c", "", "c"},
		{52, "rust", "a::b::d", "", "d"},
		{53, "rust", "a::b::c", "c_alias", "c_alias"},
		{54, "rust", "a::b::*", "", "b"},
		{55, "rust", "crate::crypto::sha256", "", "sha256"},
		{56, "rust", "self::cipher::Aes", "", "Aes"},
		{57, "rust", "super::v2", "", "v2"},
		{58, "rust", "ring::aead::AES_256_GCM", "", "AES_256_GCM"},

		// C# (5)
		{59, "csharp", "System.Security.Cryptography", "", "Cryptography"},
		{60, "csharp", "System.Security.Cryptography.Aes", "AesAlias", "AesAlias"},
		{61, "csharp", "Org.BouncyCastle.Crypto.Digests", "", "Digests"},
		{62, "csharp", "System.Text", "", "Text"},
		{63, "csharp", "My.App.V2", "", "V2"},

		// PHP (5)
		{64, "php", "phpseclib3.Crypt.AES", "", "AES"},
		{65, "php", "phpseclib3.Crypt.RSA", "RsaAlias", "RsaAlias"},
		{66, "php", "App.Crypto.Hasher", "", "Hasher"},
		{67, "php", "./lib/v2", "", "v2"},
		{68, "php", "vendor/autoload.php", "", "php"},

		// Ruby (5)
		{69, "ruby", "openssl", "", "openssl"},
		{70, "ruby", "digest/sha2", "", "sha2"},
		{71, "ruby", "active_support/v2", "", "v2"},
		{72, "ruby", "./lib/cipher", "", "cipher"},
		{73, "ruby", "net/http", "", "http"},
	}
	if len(cases) != 73 {
		t.Fatalf("cases len = %d, want 73", len(cases))
	}
	for _, c := range cases {
		imp := observe.Observation{Kind: observe.KindImport, Lang: c.lang, Symbol: c.sym, Value: c.val}
		got := imports.LocalName(imp, imports.RulesFor(c.lang))
		if got != c.want {
			t.Errorf("case #%d (%s %q=%q): LocalName = %q, want %q", c.id, c.lang, c.sym, c.val, got, c.want)
		}
		if (c.id == 12 || c.id == 13) && (got == "v+1" || got == "v-1") {
			t.Errorf("case #%d (%s %q): must not produce %q as local name", c.id, c.lang, c.sym, got)
		}
	}
}
