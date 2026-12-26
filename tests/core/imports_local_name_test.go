package core_test

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"testing"
	"testing/fstest"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/resolve"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/signals"
)

type impCase struct {
	ID       int
	Lang     string
	Symbol   string
	Value    string
	Want     string
	Rejected []string // old wrong local names that must NOT bind
}

// importCases holds all 73 cases from the import-rule probe with
// expected values equal to the language-aware answers.
var importCases = []impCase{
	// Go (14)
	{1, "go", "crypto/sha256", "", "sha256", nil},
	{2, "go", "github.com/pkg/errors", "", "errors", nil},
	{3, "go", "github.com/btcsuite/btcd/btcec/v2", "", "btcec", []string{"v2"}},
	{4, "go", "github.com/btcsuite/btcd/btcec/v2", "btcec", "btcec", []string{"v2"}},
	{5, "go", "github.com/go-chi/chi/v5", ".", "chi", []string{"v5", "."}},
	{6, "go", "crypto/sha512", "_", "sha512", []string{"_"}},
	{7, "go", "crypto/aes", ".", "aes", []string{"."}},
	{8, "go", "golang.org/x/crypto/chacha20poly1305", "cc20", "cc20", []string{"chacha20poly1305"}},
	{9, "go", "gopkg.in/yaml.v3", "", "yaml", nil},
	{10, "go", "example.com/pkg/v0", "", "pkg", []string{"v0"}},
	{11, "go", "example.com/pkg/v2/sub", "", "sub", nil},
	{12, "go", "example.com/pkg/v+1", "", "pkg", []string{"v+1"}},
	{13, "go", "example.com/pkg/v-1", "", "pkg", []string{"v-1"}},
	{14, "go", "v2", "", "v2", nil},

	// Python (11)
	{15, "python", "hashlib", "", "hashlib", nil},
	{16, "python", "os.path", "", "path", nil},
	{17, "python", "cryptography.hazmat.primitives.hashes", "h", "h", []string{"hashes"}},
	{18, "python", "Crypto.Cipher.AES", "", "AES", nil},
	{19, "python", "Crypto.Hash.SHA256", "s256", "s256", []string{"SHA256"}},
	{20, "python", ".utils", "", "utils", nil},
	{21, "python", "..crypto.aes", "", "aes", nil},
	{22, "python", "...core.hash", "h", "h", []string{"hash"}},
	{23, "python", "Crypto.Cipher.*", "", "Cipher", nil},
	{24, "python", ".*", "", "", nil},
	{25, "python", "pkg.v2", "", "v2", nil},

	// Java (8)
	{26, "java", "javax.crypto.Cipher", "", "Cipher", nil},
	{27, "java", "javax.crypto.*", "", "crypto", nil},
	{28, "java", "java.security.MessageDigest.getInstance", "", "getInstance", nil},
	{29, "java", "java.security.spec.*", "", "spec", nil},
	{30, "java", "org.bouncycastle.jce.provider.BouncyCastleProvider", "", "BouncyCastleProvider", nil},
	{31, "java", "com.example.v2", "", "v2", nil},
	{32, "java", "com.example.v2.*", "", "v2", nil},
	{33, "java", "java.util.*", "", "util", nil},

	// JavaScript / TypeScript (15)
	{34, "javascript", "crypto", "", "crypto", nil},
	{35, "javascript", "node:crypto", "", "crypto", nil},
	{36, "javascript", "node:fs/promises", "", "promises", nil},
	{37, "javascript", "node:crypto.createHash", "", "createHash", nil},
	{38, "javascript", "node:crypto.createHash", "ch", "ch", []string{"createHash"}},
	{39, "typescript", "@noble/hashes/sha256", "", "sha256", nil},
	{40, "typescript", "@noble/ciphers/aes", "aes", "aes", nil},
	{41, "javascript", "@a/b", "", "b", nil},
	{42, "javascript", "@a/b", "ns", "ns", []string{"b"}},
	{43, "javascript", "@a/b.foo", "", "foo", nil},
	{44, "javascript", "crypto", "c", "c", nil},
	{45, "javascript", "@scope/pkg.createHmac", "hmac", "hmac", []string{"createHmac"}},
	{46, "javascript", "some-lib/v2", "", "v2", []string{"some-lib"}},
	{47, "typescript", "@org/pkg/v2", "", "v2", []string{"pkg"}},
	{48, "javascript", "./utils/v2", "", "v2", []string{"utils"}},

	// Rust (10)
	{49, "rust", "crypto", "mod", "", []string{"mod"}},
	{50, "rust", "std::collections::HashMap", "", "HashMap", nil},
	{51, "rust", "a::b::c", "", "c", nil},
	{52, "rust", "a::b::d", "", "d", nil},
	{53, "rust", "a::b::c", "c_alias", "c_alias", []string{"c"}},
	{54, "rust", "a::b::*", "", "b", nil},
	{55, "rust", "crate::crypto::sha256", "", "sha256", nil},
	{56, "rust", "self::cipher::Aes", "", "Aes", nil},
	{57, "rust", "super::v2", "", "v2", nil},
	{58, "rust", "ring::aead::AES_256_GCM", "", "AES_256_GCM", nil},

	// C# (5)
	{59, "csharp", "System.Security.Cryptography", "", "Cryptography", nil},
	{60, "csharp", "System.Security.Cryptography.Aes", "AesAlias", "AesAlias", []string{"Aes"}},
	{61, "csharp", "Org.BouncyCastle.Crypto.Digests", "", "Digests", nil},
	{62, "csharp", "System.Text", "", "Text", nil},
	{63, "csharp", "My.App.V2", "", "V2", nil},

	// PHP (5)
	{64, "php", "phpseclib3.Crypt.AES", "", "AES", nil},
	{65, "php", "phpseclib3.Crypt.RSA", "RsaAlias", "RsaAlias", []string{"RSA"}},
	{66, "php", "App.Crypto.Hasher", "", "Hasher", nil},
	{67, "php", "./lib/v2", "", "v2", []string{"lib"}},
	{68, "php", "vendor/autoload.php", "", "php", nil},

	// Ruby (5)
	{69, "ruby", "openssl", "", "openssl", nil},
	{70, "ruby", "digest/sha2", "", "sha2", nil},
	{71, "ruby", "active_support/v2", "", "v2", []string{"active_support"}},
	{72, "ruby", "./lib/cipher", "", "cipher", nil},
	{73, "ruby", "net/http", "", "http", nil},
}

func impUniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func impMustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func impKB(t *testing.T) *knowledge.KB {
	t.Helper()
	var aliases []string
	var sigSyms []string
	var langs []string
	for _, c := range importCases {
		aliases = append(aliases, c.Symbol+".TARGET")
		sigSyms = append(sigSyms, fmt.Sprintf("%s.check%d", c.Symbol, c.ID))
		langs = append(langs, c.Lang)
	}
	aliases = impUniqueStrings(aliases)
	sigSyms = impUniqueStrings(sigSyms)
	langs = impUniqueStrings(langs)

	var bindings []string
	for _, l := range langs {
		bindings = append(bindings, scanengBind("p1-"+l, l, "probe", "use", "encrypt", scanengFrom(0, "name"), ""))
	}

	sigDoc := map[string]any{
		"schema_version": 1,
		"signals": []map[string]any{{
			"id":          "p1-import-probe",
			"title":       "P1 import local probe",
			"description": "Tests import local name binding",
			"kind":        "other",
			"candidate":   true,
			"flags":       []string{"insecure-config"},
			"severity":    "low",
			"confidence":  "medium",
			"message":     "possible insecure configuration in test",
			"sources":     []map[string]string{{"title": "s", "url": "https://example.org/s", "accessed": "2026-01-01"}},
			"review_by":   "2027-01-01",
			"patterns": []map[string]any{{
				"id":        "p1-call",
				"languages": langs,
				"on":        []string{"call"},
				"symbols":   sigSyms,
			}},
		}},
	}

	aliasJSON := impMustJSON(t, aliases)
	fsys := fstest.MapFS{
		"entities/test.json": {Data: []byte(`{"schema_version":1,"entities":[` + scanengEnt("AES", "block-cipher", "", `"quantum":"grover-reduced","aliases":`+string(aliasJSON)) + `]}`)},
		"bindings/test.json": {Data: []byte(`{"schema_version":1,"bindings":[` + strings.Join(bindings, ",") + `]}`)},
		"signals.json":       {Data: impMustJSON(t, sigDoc)},
	}
	kb, err := knowledge.Load(fsys)
	if err != nil {
		t.Fatalf("impKB: %v", err)
	}
	return kb
}

func TestImportLocalNameCallers(t *testing.T) {
	t.Parallel()
	if len(importCases) != 73 {
		t.Fatalf("importCases has %d cases, want 73", len(importCases))
	}
	kb := impKB(t)
	scanEng := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	sigEng, err := signals.New(kb)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("scan", func(t *testing.T) {
		for _, c := range importCases {
			obsBase := []observe.Observation{
				{Kind: observe.KindImport, Lang: c.Lang, File: "f", Line: 1, Col: 1, Symbol: c.Symbol, Value: c.Value},
				{Kind: observe.KindImport, Lang: c.Lang, File: "f", Line: 2, Col: 1, Symbol: "probe"},
			}
			if c.Want != "" {
				obs := append(append([]observe.Observation(nil), obsBase...), observe.Observation{
					Kind: observe.KindCall, Lang: c.Lang, File: "f", Line: 3, Col: 1, Symbol: "probe.use",
					Args: []observe.Arg{{Kind: observe.ArgIdentifier, Value: c.Want + ".TARGET"}},
				})
				fs := scanEng.MatchFile(obs, "")
				if len(fs) != 1 || fs[0].Status != "resolved" || fs[0].Algorithm != "AES" {
					t.Errorf("case #%d (%s %q=%q): scan want %q to resolve AES, got %+v", c.ID, c.Lang, c.Symbol, c.Value, c.Want, fs)
				}
			} else {
				obs := append(append([]observe.Observation(nil), obsBase...), observe.Observation{
					Kind: observe.KindCall, Lang: c.Lang, File: "f", Line: 3, Col: 1, Symbol: "probe.use",
					Args: []observe.Arg{{Kind: observe.ArgIdentifier, Value: "TARGET"}},
				})
				fs := scanEng.MatchFile(obs, "")
				if len(fs) != 1 || fs[0].Status == "resolved" {
					t.Errorf("case #%d (%s %q=%q): scan expected unresolved for empty local name, got %+v", c.ID, c.Lang, c.Symbol, c.Value, fs)
				}
			}
			for _, bad := range c.Rejected {
				obs := append(append([]observe.Observation(nil), obsBase...), observe.Observation{
					Kind: observe.KindCall, Lang: c.Lang, File: "f", Line: 3, Col: 1, Symbol: "probe.use",
					Args: []observe.Arg{{Kind: observe.ArgIdentifier, Value: bad + ".TARGET"}},
				})
				fs := scanEng.MatchFile(obs, "")
				if len(fs) > 0 && fs[0].Status == "resolved" {
					t.Errorf("case #%d (%s %q=%q): scan must NOT bind rejected local %q, got %+v", c.ID, c.Lang, c.Symbol, c.Value, bad, fs)
				}
			}
		}
	})

	t.Run("signals", func(t *testing.T) {
		for _, c := range importCases {
			suffix := fmt.Sprintf(".check%d", c.ID)
			imp := observe.Observation{Kind: observe.KindImport, Lang: c.Lang, File: "f", Line: 1, Col: 1, Symbol: c.Symbol, Value: c.Value}
			if c.Want != "" {
				hits := sigEng.MatchFileHits([]observe.Observation{
					imp,
					{Kind: observe.KindCall, Lang: c.Lang, File: "f", Line: 2, Col: 1, Symbol: c.Want + suffix},
				}, "", nil)
				if len(hits) != 1 {
					t.Errorf("case #%d (%s %q=%q): signals want %q to match, got %d hits (%+v)", c.ID, c.Lang, c.Symbol, c.Value, c.Want, len(hits), hits)
				}
			} else {
				hits := sigEng.MatchFileHits([]observe.Observation{
					imp,
					{Kind: observe.KindCall, Lang: c.Lang, File: "f", Line: 2, Col: 1, Symbol: suffix},
				}, "", nil)
				if len(hits) != 0 {
					t.Errorf("case #%d (%s %q=%q): signals expected 0 hits for empty local name, got %+v", c.ID, c.Lang, c.Symbol, c.Value, hits)
				}
			}
			for _, bad := range c.Rejected {
				hits := sigEng.MatchFileHits([]observe.Observation{
					imp,
					{Kind: observe.KindCall, Lang: c.Lang, File: "f", Line: 2, Col: 1, Symbol: bad + suffix},
				}, "", nil)
				if len(hits) != 0 {
					t.Errorf("case #%d (%s %q=%q): signals must NOT bind rejected local %q, got %+v", c.ID, c.Lang, c.Symbol, c.Value, bad, hits)
				}
			}
		}
	})

	t.Run("resolve", func(t *testing.T) {
		for _, c := range importCases {
			if strings.HasSuffix(c.Symbol, ".*") || strings.HasSuffix(c.Symbol, "::*") {
				continue // resolve handles wildcard imports via x.stars before calling importLocal
			}
			constObs, mainFile, sep, runnable := impResolveFixture(c)
			if !runnable {
				continue
			}
			imp := observe.Observation{Kind: observe.KindImport, Lang: c.Lang, File: mainFile, Line: 1, Col: 1, Symbol: c.Symbol, Value: c.Value}
			if c.Want != "" {
				call := observe.Observation{
					Kind: observe.KindCall, Lang: c.Lang, File: mainFile, Line: 2, Col: 1, Symbol: "use",
					Args: []observe.Arg{{Kind: observe.ArgIdentifier, Value: c.Want + sep + "TARGET"}},
				}
				sumC := resolve.Summarize(constObs.File, constObs.Lang, []observe.Observation{constObs}, nil)
				sumM := resolve.Summarize(mainFile, c.Lang, []observe.Observation{imp, call}, nil)
				repo := resolve.NewRepo([]*resolve.FileSummary{sumC, sumM}, resolve.RepoOptions{})
				out, _ := repo.Rewrite([]observe.Observation{imp, call})
				if got := out[1].Args[0].Resolved; got != "aes-256" {
					t.Errorf("case #%d (%s %q=%q): resolve want %q to resolve TARGET, got %q (via %q)", c.ID, c.Lang, c.Symbol, c.Value, c.Want, got, out[1].Via)
				}
			}
			for _, bad := range c.Rejected {
				call := observe.Observation{
					Kind: observe.KindCall, Lang: c.Lang, File: mainFile, Line: 2, Col: 1, Symbol: "use",
					Args: []observe.Arg{{Kind: observe.ArgIdentifier, Value: bad + sep + "TARGET"}},
				}
				sumC := resolve.Summarize(constObs.File, constObs.Lang, []observe.Observation{constObs}, nil)
				sumM := resolve.Summarize(mainFile, c.Lang, []observe.Observation{imp, call}, nil)
				repo := resolve.NewRepo([]*resolve.FileSummary{sumC, sumM}, resolve.RepoOptions{})
				out, _ := repo.Rewrite([]observe.Observation{imp, call})
				if got := out[1].Args[0].Resolved; got != "" {
					t.Errorf("case #%d (%s %q=%q): resolve must NOT bind rejected local %q, got %q", c.ID, c.Lang, c.Symbol, c.Value, bad, got)
				}
			}
		}
	})
}

func impResolveFixture(c impCase) (constObs observe.Observation, mainFile, sep string, ok bool) {
	switch c.Lang {
	case "go":
		dir := c.Symbol
		if i := strings.LastIndexByte(dir, '/'); i >= 0 {
			dir = dir[i+1:]
		}
		return observe.Observation{
			Kind: observe.KindConstant, Lang: "go", File: dir + "/c.go", Line: 1, Col: 1, Symbol: "TARGET", Value: "aes-256",
		}, "app/main.go", ".", true
	case "python":
		mainFile = "a/b/c/main.py"
		sym := strings.TrimSuffix(c.Symbol, ".*")
		var modFile string
		if strings.HasPrefix(sym, ".") {
			dots := 0
			for dots < len(sym) && sym[dots] == '.' {
				dots++
			}
			parts := []string{"a", "b", "c"}
			parts = parts[:len(parts)-(dots-1)]
			if rest := sym[dots:]; rest != "" {
				parts = append(parts, strings.Split(rest, ".")...)
			}
			modFile = strings.Join(parts, "/") + ".py"
		} else {
			modFile = strings.ReplaceAll(sym, ".", "/") + ".py"
		}
		return observe.Observation{
			Kind: observe.KindConstant, Lang: "python", File: modFile, Line: 1, Col: 1, Symbol: "TARGET", Value: "aes-256",
		}, mainFile, ".", true
	case "java":
		sym := strings.TrimSuffix(c.Symbol, ".*")
		i := strings.LastIndexByte(sym, '.')
		pkgPath := strings.ReplaceAll(sym[:i], ".", "/")
		cls := sym[i+1:]
		return observe.Observation{
			Kind: observe.KindConstant, Lang: "java", File: pkgPath + "/" + cls + ".java", Line: 1, Col: 1, Class: cls, Symbol: cls + ".TARGET", Value: "aes-256",
		}, "app/Main.java", ".", true
	case "javascript":
		if !strings.HasPrefix(c.Symbol, "./") {
			return observe.Observation{}, "", "", false
		}
		clean := path.Clean(c.Symbol)
		return observe.Observation{
			Kind: observe.KindConstant, Lang: "javascript", File: clean + ".js", Line: 1, Col: 1, Symbol: "TARGET", Value: "aes-256",
		}, "main.js", ".", true
	case "rust":
		if strings.HasPrefix(c.Symbol, "super::") {
			return observe.Observation{}, "", "", false
		}
		sym := strings.TrimSuffix(strings.TrimPrefix(c.Symbol, "self::"), "::*")
		f := strings.ReplaceAll(sym, "::", "/") + ".rs"
		return observe.Observation{
			Kind: observe.KindConstant, Lang: "rust", File: f, Line: 1, Col: 1, Symbol: "TARGET", Value: "aes-256",
		}, "main.rs", "::", true
	default:
		return observe.Observation{}, "", "", false
	}
}
