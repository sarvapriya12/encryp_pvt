package core_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func scanSingleSourceFile(t *testing.T, filename, src string) []finding.Finding {
	t.Helper()
	res, err := scan.Run(
		context.Background(),
		resolveTree(t, map[string]string{filename: src}),
		resolveKB(t),
		scan.DefaultReaders(),
		scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	return res.Document.Findings
}

func TestSqlGuardAndSemantics(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		sql        string
		wantCount  int
		wantStatus string
		wantAlg    string
		wantMode   string
		wantBits   int
		wantHash   string
	}{
		{
			name: "case-insensitive-md5-lower", sql: "select md5('abc');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "MD5",
		},
		{
			name: "case-insensitive-md5-mixed", sql: "SELECT Md5('abc');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "MD5",
		},
		{
			name: "pgcrypto-digest-md5", sql: "SELECT DIGEST(payload, 'md5');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "MD5",
		},
		{
			name: "pgcrypto-hmac-sha256", sql: "SELECT hmac(data, key, 'sha256');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "HMAC", wantHash: "SHA-256",
		},
		{
			name: "pgcrypto-gen-salt-bf-is-bcrypt-not-blowfish", sql: "SELECT gen_salt('bf');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "bcrypt",
		},
		{
			name: "pgcrypto-crypt-nested-gen-salt", sql: "SELECT crypt(pw, gen_salt('bf'));",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "bcrypt",
		},
		{
			name: "pgcrypto-encrypt-aes-cbc-pkcs", sql: "SELECT encrypt(data, key, 'aes-cbc/pad:pkcs');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "AES", wantMode: "CBC",
		},
		{
			name: "pgcrypto-decrypt-aes-cbc-pkcs", sql: "SELECT decrypt(ct, key, 'aes-cbc/pad:pkcs');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "AES", wantMode: "CBC",
		},
		{
			name: "pgcrypto-encrypt-bf-is-blowfish-with-cbc-default", sql: "SELECT encrypt(data, key, 'bf');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "Blowfish", wantMode: "CBC",
		},
		{
			name: "pgcrypto-pgp-sym-encrypt-unknown", sql: "SELECT pgp_sym_encrypt('abc', 'secret');",
			wantCount: 1, wantStatus: finding.StatusUnknown,
		},
		{
			name: "mysql-sha2-256", sql: "SELECT SHA2(col, 256);",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "SHA-256",
		},
		{
			name: "mysql-sha2-dynamic-unknown", sql: "SELECT SHA2(col, bits_col);",
			wantCount: 1, wantStatus: finding.StatusUnknown,
		},
		{
			name: "mysql-aes-encrypt-mode-unknown", sql: "SELECT AES_ENCRYPT('abc', 'secret');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "AES", wantMode: "",
		},
		{
			name: "mysql-des-encrypt", sql: "SELECT DES_ENCRYPT('abc', 'secret');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "3DES",
		},
		{
			name: "tsql-hashbytes-md5", sql: "SELECT HASHBYTES('MD5', col);",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "MD5",
		},
		{
			name: "tsql-encryptbypassphrase-unknown", sql: "SELECT ENCRYPTBYPASSPHRASE('pw', col);",
			wantCount: 1, wantStatus: finding.StatusUnknown,
		},
		{
			name: "tsql-create-symmetric-key-aes256", sql: "CREATE SYMMETRIC KEY K1 WITH ALGORITHM = AES_256 ENCRYPTION BY PASSWORD = 'pw';",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "AES", wantBits: 256,
		},
		{
			name: "oracle-dbms-crypto-hash-md5", sql: "SELECT DBMS_CRYPTO.HASH(x, DBMS_CRYPTO.HASH_MD5) FROM dual;",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "MD5",
		},
		{
			name: "oracle-dbms-crypto-hash-var-unknown", sql: "SELECT DBMS_CRYPTO.HASH(x, alg_var) FROM dual;",
			wantCount: 1, wantStatus: finding.StatusUnknown,
		},
		{
			name: "oracle-standard-hash-default-sha1", sql: "SELECT STANDARD_HASH(x) FROM dual;",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "SHA-1",
		},
		{
			name:      "shadow-create-function-silences-md5",
			sql:       "CREATE FUNCTION md5(x text) RETURNS text AS $$ SELECT x; $$ LANGUAGE sql;\nSELECT MD5('abc');",
			wantCount: 0,
		},
		{
			name:      "shadow-create-or-replace-silences-digest",
			sql:       "CREATE OR REPLACE FUNCTION digest(x bytea, a text) RETURNS bytea AS $$ SELECT x; $$ LANGUAGE sql;\nSELECT digest('a', 'md5');",
			wantCount: 0,
		},
		{
			name:      "shadow-unrelated-function-does-not-silence-md5",
			sql:       "CREATE FUNCTION custom_hash(x text) RETURNS text AS $$ SELECT x; $$ LANGUAGE sql;\nSELECT MD5('abc');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "MD5",
		},
		{
			name:      "commented-shadow-does-not-silence-md5",
			sql:       "-- CREATE FUNCTION md5(x text)\n/* CREATE OR REPLACE FUNCTION md5(x text) */\nSELECT MD5('abc');",
			wantCount: 1, wantStatus: finding.StatusResolved, wantAlg: "MD5",
		},
		{
			name:      "sql-line-and-block-comments-and-strings-ignored",
			sql:       "-- SELECT MD5('a');\n/*\nSELECT SHA1('b');\n*/\nSELECT 'AES_ENCRYPT(a, b)';\n",
			wantCount: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := scanSingleSourceFile(t, "query.sql", tc.sql)
			if len(fs) != tc.wantCount {
				t.Fatalf("got %d findings, want %d: %+v", len(fs), tc.wantCount, fs)
			}
			if tc.wantCount == 0 {
				return
			}
			f := fs[0]
			if f.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q (%+v)", f.Status, tc.wantStatus, f)
			}
			if f.Algorithm != tc.wantAlg {
				t.Errorf("algorithm = %q, want %q (%+v)", f.Algorithm, tc.wantAlg, f)
			}
			if f.Mode != tc.wantMode {
				t.Errorf("mode = %q, want %q (%+v)", f.Mode, tc.wantMode, f)
			}
			if tc.wantBits != 0 && f.KeyBits != tc.wantBits {
				t.Errorf("key_bits = %d, want %d (%+v)", f.KeyBits, tc.wantBits, f)
			}
			if tc.wantHash != "" && f.Hash != tc.wantHash {
				t.Errorf("hash = %q, want %q (%+v)", f.Hash, tc.wantHash, f)
			}
		})
	}
}

func TestHaskellReferenceGuards(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		hs        string
		wantCount int
		wantAlg   string
		wantBits  int
	}{
		{
			name:      "positive-explicit-import-type-digest",
			hs:        "import Crypto.Hash (hash, MD5, Digest)\nf bs = hash bs :: Digest MD5\n",
			wantCount: 1, wantAlg: "MD5",
		},
		{
			name:      "positive-open-import-hashwith",
			hs:        "import Crypto.Hash\nf bs = hashWith SHA256 bs\n",
			wantCount: 1, wantAlg: "SHA-256",
		},
		{
			name:      "positive-qualified-alias",
			hs:        "import qualified Crypto.Hash as H\nf bs = H.hashWith H.SHA256 bs\n",
			wantCount: 1, wantAlg: "SHA-256",
		},
		{
			name:      "positive-cipher-aes128-with-prime-identifier",
			hs:        "import Crypto.Cipher.AES (AES128)\nf k' b = cipherInit k' :: AES128\n",
			wantCount: 1, wantAlg: "AES", wantBits: 128,
		},
		{
			name:      "negative-no-import",
			hs:        "f bs = hash bs :: Digest MD5\n",
			wantCount: 0,
		},
		{
			name:      "negative-wrong-import",
			hs:        "import Other.Crypto (MD5)\nf bs = hash bs :: Digest MD5\n",
			wantCount: 0,
		},
		{
			name:      "negative-qualified-used-bare",
			hs:        "import qualified Crypto.Hash as H\nf bs = hashWith SHA256 bs\n",
			wantCount: 0,
		},
		{
			name:      "negative-explicit-import-omits-md5",
			hs:        "import Crypto.Hash (hash, Digest)\nf bs = hash bs :: Digest MD5\n",
			wantCount: 0,
		},
		{
			name:      "negative-hiding-md5",
			hs:        "import Crypto.Hash hiding (MD5)\nf bs = hash bs :: Digest MD5\n",
			wantCount: 0,
		},
		{
			name:      "negative-shadow-data-md5",
			hs:        "import Crypto.Hash\ndata MD5 = MD5\nf bs = hash bs :: Digest MD5\n",
			wantCount: 0,
		},
		{
			name:      "negative-shadow-newtype-sha256",
			hs:        "import Crypto.Hash\nnewtype SHA256 = SHA256 String\nf :: SHA256 -> SHA256\nf = id\n",
			wantCount: 0,
		},
		{
			name:      "negative-nested-block-and-line-comments",
			hs:        "{- outer {- inner MD5 -} still comment SHA256 -}\nimport Crypto.Hash\n-- f = hashWith SHA1\nx = \"MD5\"\n",
			wantCount: 0,
		},
		{
			name:      "negative-near-miss-identifier",
			hs:        "import Crypto.Hash\ndata MD5Hash = MD5Hash\nf = MD5Hash\n",
			wantCount: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := scanSingleSourceFile(t, "Main.hs", tc.hs)
			if len(fs) != tc.wantCount {
				t.Fatalf("got %d findings, want %d: %+v", len(fs), tc.wantCount, fs)
			}
			if tc.wantCount == 0 {
				return
			}
			f := fs[0]
			if f.Evidence != "mentioned" {
				t.Errorf("evidence = %q, want mentioned (%+v)", f.Evidence, f)
			}
			if f.Status != finding.StatusResolved || f.Algorithm != tc.wantAlg {
				t.Errorf("got status=%q alg=%q, want resolved/%q (%+v)", f.Status, f.Algorithm, tc.wantAlg, f)
			}
			if tc.wantBits != 0 && f.KeyBits != tc.wantBits {
				t.Errorf("key_bits = %d, want %d (%+v)", f.KeyBits, tc.wantBits, f)
			}
		})
	}
}

func TestSqlhsSnippetsRun(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	readers := scan.WithReaderData(scan.DefaultReaders(), kb).(observe.Readers)
	langs := map[string]bool{"sql": true, "haskell": true}
	runSnippet := func(lang, code string) (resolved map[string]bool, hasUnknown bool) {
		obs, err := readers.Read(context.Background(), observe.File{Path: "sample", Lang: lang, Content: []byte(code)})
		if err != nil {
			t.Fatal(err)
		}
		resolved = map[string]bool{}
		for _, f := range engine.MatchFile(obs, "normal") {
			if f.Status == finding.StatusUnknown {
				hasUnknown = true
			}
			if f.Algorithm != "" {
				resolved[f.Algorithm] = true
			}
			if f.Mode != "" {
				resolved[f.Mode] = true
				if f.Algorithm != "" {
					resolved[f.Algorithm+"-"+f.Mode] = true
				}
			}
			if f.KeyBits > 0 && f.Algorithm != "" {
				resolved[fmt.Sprintf("%s-%d", f.Algorithm, f.KeyBits)] = true
			}
		}
		return resolved, hasUnknown
	}
	for _, b := range kb.Bindings() {
		if !langs[b.Language] {
			continue
		}
		for _, s := range b.Tests.Positive {
			got, hasUnknown := runSnippet(b.Language, s.Code)
			if s.Expect == "unknown" {
				if !hasUnknown {
					t.Errorf("%s: %q gave resolved=%v unknown=%v, want unknown", b.ID, s.Code, got, hasUnknown)
				}
				continue
			}
			if !got[s.Expect] {
				t.Errorf("%s: %q gave %v, want %s", b.ID, s.Code, got, s.Expect)
			}
		}
		for _, s := range b.Tests.Negative {
			got, hasUnknown := runSnippet(b.Language, s.Code)
			if len(got) > 0 || hasUnknown {
				t.Errorf("%s: negative %q gave resolved=%v unknown=%v", b.ID, s.Code, got, hasUnknown)
			}
		}
	}
}

func TestSqlhsFixturesAndManifests(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	readers := scan.WithReaderData(scan.DefaultReaders(), kb).(observe.Readers)

	matchHits := func(lang, file string, kinds []string) []string {
		obs, err := readers.Read(context.Background(), observe.File{
			Path:    "fixture/" + strings.TrimSuffix(file, ".txt"),
			Lang:    lang,
			Content: mustReadFixture(t, lang, file),
		})
		if err != nil {
			t.Fatal(err)
		}
		wantKind := map[string]bool{}
		for _, k := range kinds {
			wantKind[k] = true
		}
		var filtered []observe.Observation
		for _, o := range obs {
			if o.Kind == observe.KindImport || wantKind[string(o.Kind)] {
				filtered = append(filtered, o)
			}
		}
		set := map[string]bool{}
		for _, f := range engine.MatchFile(filtered, "normal") {
			ent := "unknown"
			if f.Status == finding.StatusResolved {
				ent = f.Algorithm
				if f.Mode != "" {
					ent = f.Algorithm + "-" + f.Mode
				} else if f.KeyBits > 0 {
					ent = fmt.Sprintf("%s-%d", f.Algorithm, f.KeyBits)
				}
			}
			set[f.Rule+"="+ent] = true
		}
		out := make([]string, 0, len(set))
		for k := range set {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	for _, lang := range []string{"sql", "haskell"} {
		raw, err := os.ReadFile(filepath.Join("testdata", "bindings", lang, "manifest.json"))
		if err != nil {
			t.Fatalf("manifest for %s: %v", lang, err)
		}
		var m scanbindManifest
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("manifest for %s: %v", lang, err)
		}
		inGroup := map[string]bool{}
		for _, g := range m.Groups {
			for _, id := range g.Bindings {
				inGroup[id] = true
			}
			gotPos := matchHits(lang, g.Positive.File, g.Kinds)
			if d := scanbindDiff(g.Positive.Hits, gotPos); d != "" {
				t.Errorf("%s/%s positive mismatch:%s", lang, g.ID, d)
			}
			gotNeg := matchHits(lang, g.Negative.File, g.Kinds)
			if d := scanbindDiff(g.Negative.Hits, gotNeg); d != "" {
				t.Errorf("%s/%s negative mismatch:%s", lang, g.ID, d)
			}
		}
		for _, b := range kb.Bindings() {
			if b.Language == lang && !inGroup[b.ID] {
				t.Errorf("%s: binding %s missing from manifest.json", lang, b.ID)
			}
		}
	}
}
