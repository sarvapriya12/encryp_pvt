package core_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestBindLexicalImportGuards(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		lang, ext, positive, negative, shadow, algorithm string
	}{
		{
			lang: "swift", ext: ".swift", algorithm: "MD5",
			positive: "import CryptoKit\nlet d = Insecure.MD5.hash(data: bytes)",
			negative: "import Other\nlet d = Insecure.MD5.hash(data: bytes)",
			shadow:   "enum Insecure { enum MD5 { static func hash(data: Any) {} } }\nlet d = Insecure.MD5.hash(data: bytes)",
		},
		{
			lang: "swift", ext: ".swift", algorithm: "AES-GCM",
			positive: "import CryptoKit\nlet b = try AES.GCM.seal(msg, using: key)",
			negative: "import Other\nlet b = try AES.GCM.seal(msg, using: key)",
			shadow:   "struct AES { struct GCM { static func seal(_ m: Any, using: Any) {} } }\nlet b = AES.GCM.seal(msg, using: key)",
		},
		{
			lang: "swift", ext: ".swift", algorithm: "MD5",
			positive: "import CommonCrypto\nCC_MD5(ptr, len, &out)",
			negative: "import Other\nCC_MD5(ptr, len, &out)",
			shadow:   "func CC_MD5() {}\nCC_MD5()",
		},
		{
			lang: "perl", ext: ".pl", algorithm: "MD5",
			positive: "use Digest::MD5 qw(md5_hex);\nmy $h = md5_hex(\"abc\");",
			negative: "use Other qw(md5_hex);\nmy $h = md5_hex(\"abc\");",
			shadow:   "sub md5_hex { return $_[0]; }\nmy $h = md5_hex(\"abc\");",
		},
		{
			lang: "perl", ext: ".pl", algorithm: "RSA",
			positive: "use Crypt::OpenSSL::RSA;\nmy $r = Crypt::OpenSSL::RSA->generate_key(2048);",
			negative: "use Other::RSA;\nmy $r = Crypt::OpenSSL::RSA->generate_key(2048);",
			shadow:   "package Crypt::OpenSSL::RSA; sub generate_key {}\nmy $r = Crypt::OpenSSL::RSA->generate_key(2048);",
		},
		{
			lang: "perl", ext: ".pl", algorithm: "AES",
			positive: "use Crypt::Mode::ECB;\nmy $m = Crypt::Mode::ECB->new(\"AES\");",
			negative: "use Other::ECB;\nmy $m = Crypt::Mode::ECB->new(\"AES\");",
			shadow:   "package Crypt::Mode::ECB; sub new {}\nmy $m = Crypt::Mode::ECB->new(\"AES\");",
		},
		{
			lang: "dart", ext: ".dart", algorithm: "MD5",
			positive: "import 'package:crypto/crypto.dart';\nvoid f() { md5.convert(bytes); }",
			negative: "import 'package:other/crypto.dart';\nvoid f() { md5.convert(bytes); }",
			shadow:   "class M { void convert(x) {} }\nfinal md5 = M();\nvoid f() { md5.convert(bytes); }",
		},
		{
			lang: "dart", ext: ".dart", algorithm: "AES",
			positive: "import 'package:pointycastle/export.dart';\nvoid f() { final c = AESEngine(); }",
			negative: "import 'package:other/export.dart';\nvoid f() { final c = AESEngine(); }",
			shadow:   "class AESEngine {}\nvoid f() { final c = AESEngine(); }",
		},
	} {
		t.Run(tc.lang+"/"+tc.algorithm, func(t *testing.T) {
			for _, sample := range []struct {
				name, src string
				want      bool
			}{
				{"positive", tc.positive, true},
				{"negative", tc.negative, false},
				{"shadow", tc.shadow, false},
			} {
				t.Run(sample.name, func(t *testing.T) {
					res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{"sample" + tc.ext: sample.src}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true})
					if err != nil {
						t.Fatal(err)
					}
					got := false
					for _, f := range res.Document.Findings {
						alg := f.Algorithm
						if f.Mode != "" && alg != "" {
							alg = alg + "-" + f.Mode
						}
						if (f.Algorithm == tc.algorithm || alg == tc.algorithm) && f.Status == finding.StatusResolved {
							got = true
						}
					}
					if got != sample.want {
						t.Fatalf("%s %s: resolved %s = %v; findings: %+v", tc.lang, sample.name, tc.algorithm, got, res.Document.Findings)
					}
				})
			}
		})
	}
}

func TestBindBatchCertutil(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src, wantStatus, wantAlg string
	}{
		{"md5", "certutil -hashfile f MD5\n", finding.StatusResolved, "MD5"},
		{"exe-quoted-sha256", "@certutil.exe -hashfile \"my file.bin\" SHA256\n", finding.StatusResolved, "SHA-256"},
		{"default-sha1", "certutil -hashfile f\n", finding.StatusResolved, "SHA-1"},
		{"var-alg-unknown", "certutil -hashfile %FILE% %ALG%\n", finding.StatusUnknown, ""},
		{"other-subcommand", "certutil -dump cert.cer\n", "", ""},
		{"rem-comment", "REM certutil -hashfile f MD5\n", "", ""},
		{"colon-comment", ":: certutil -hashfile f MD5\n", "", ""},
		{"echo-command", "echo certutil -hashfile f MD5\n", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{"run.bat": tc.src}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true})
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantStatus == "" {
				if len(res.Document.Findings) != 0 {
					t.Fatalf("expected no findings, got %+v", res.Document.Findings)
				}
				return
			}
			for _, f := range res.Document.Findings {
				if f.Status == tc.wantStatus && f.Algorithm == tc.wantAlg {
					return
				}
			}
			t.Fatalf("want status=%q alg=%q, got %+v", tc.wantStatus, tc.wantAlg, res.Document.Findings)
		})
	}
}

func TestBindSnippetsRun(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	readers := scan.WithReaderData(scan.DefaultReaders(), kb).(observe.Readers)
	langs := map[string]bool{"swift": true, "perl": true, "dart": true, "batch": true}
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

func TestBindFixturesAndManifests(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	readers := scan.WithReaderData(scan.DefaultReaders(), kb).(observe.Readers)
	for _, lang := range []string{"swift", "perl", "dart", "batch"} {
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
			posObs, err := readers.Read(context.Background(), observe.File{
				Path:    "fixture/" + strings.TrimSuffix(g.Positive.File, ".txt"),
				Lang:    lang,
				Content: mustReadFixture(t, lang, g.Positive.File),
			})
			if err != nil {
				t.Fatal(err)
			}
			gotPos := bindHits(kb, lang, g.Kinds, posObs)
			if d := scanbindDiff(g.Positive.Hits, gotPos); d != "" {
				t.Errorf("%s/%s positive mismatch:%s", lang, g.ID, d)
			}
			negObs, err := readers.Read(context.Background(), observe.File{
				Path:    "fixture/" + strings.TrimSuffix(g.Negative.File, ".txt"),
				Lang:    lang,
				Content: mustReadFixture(t, lang, g.Negative.File),
			})
			if err != nil {
				t.Fatal(err)
			}
			gotNeg := bindHits(kb, lang, g.Kinds, negObs)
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

func mustReadFixture(t *testing.T, lang, file string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "bindings", lang, file))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bindHits(kb *knowledge.KB, lang string, kinds []string, obs []observe.Observation) []string {
	want := map[string]bool{}
	for _, k := range kinds {
		want[k] = true
	}
	var imports []observe.Observation
	for _, o := range obs {
		if o.Kind == observe.KindImport {
			imports = append(imports, o)
		}
	}
	requireImport := langpkg.Get(lang).Calls.RequireImport && langpkg.Get(lang).Calls.BindingLang == ""
	set := map[string]bool{}
	for _, o := range obs {
		if !want[string(o.Kind)] || o.Symbol == "" {
			continue
		}
		for _, b := range kb.BindingsFor(lang, "", o.Symbol) {
			if requireImport && b.Match != "member-name" && b.Library != "" && !bindHasLibraryImport(b.Library, imports) {
				continue
			}
			if b.AnyArgEquals != "" {
				matched := false
				for _, a := range o.Args {
					if a.Kind != observe.ArgUnknown && a.Value == b.AnyArgEquals {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			ent := b.Entity
			if b.UnknownReason != "" {
				ent = "unknown"
			} else if b.EntityFrom != nil {
				ent = scanbindEntityFrom(kb, *b.EntityFrom, o)
			}
			set[b.ID+"="+ent] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func bindHasLibraryImport(lib string, imports []observe.Observation) bool {
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "::", ".")) }
	wantRaw := strings.ToLower(lib)
	wantNorm := norm(lib)
	for _, imp := range imports {
		gotRaw := strings.ToLower(imp.Symbol)
		gotNorm := norm(imp.Symbol)
		if gotRaw == wantRaw || gotNorm == wantNorm ||
			strings.HasPrefix(gotRaw, wantRaw+"/") || strings.HasPrefix(gotNorm, wantNorm+".") {
			return true
		}
	}
	return false
}
