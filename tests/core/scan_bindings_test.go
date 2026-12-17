package core_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/golang"
	"encrypinv/internal/core/readers/java"
	"encrypinv/internal/core/readers/python"
)

// Stage 06 step 1 and 6: the binding data for Go, Python and Java. Every
// fixture pair listed in testdata/bindings/<lang>/manifest.json is read by the
// matching reader and each call, config-key (or, for the import groups, import)
// observation is looked up in the embedded bindings with the knowledge
// package's lookup API. The outcome must equal the manifest exactly.

var scanbindLangs = []string{"go", "python", "java"}

var (
	scanbindOnce sync.Once
	scanbindKB   *knowledge.KB
	scanbindErr  error
)

func scanbindLoad(t testing.TB) *knowledge.KB {
	t.Helper()
	scanbindOnce.Do(func() { scanbindKB, scanbindErr = knowledge.Load(data.Knowledge()) })
	if scanbindErr != nil {
		t.Fatalf("knowledge.Load(embedded): %v", scanbindErr)
	}
	return scanbindKB
}

type scanbindSide struct {
	File           string   `json:"file"`
	Hits           []string `json:"hits"`
	ForbidEntities []string `json:"forbid_entities"`
}

type scanbindGroup struct {
	ID            string       `json:"id"`
	Title         string       `json:"title"`
	LookupLibrary string       `json:"lookup_library"`
	Kinds         []string     `json:"kinds"`
	Bindings      []string     `json:"bindings"`
	Positive      scanbindSide `json:"positive"`
	Negative      scanbindSide `json:"negative"`
}

type scanbindManifest struct {
	Schema   int             `json:"schema"`
	Language string          `json:"language"`
	Groups   []scanbindGroup `json:"groups"`
}

func scanbindManifestFor(t testing.TB, lang string) scanbindManifest {
	t.Helper()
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
	if m.Schema != 1 || m.Language != lang {
		t.Fatalf("manifest for %s: schema %d language %q", lang, m.Schema, m.Language)
	}
	return m
}

func scanbindReadFile(t testing.TB, lang, name string) []observe.Observation {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", "bindings", lang, name))
	if err != nil {
		t.Fatal(err)
	}
	f := observe.File{Path: "fixture/" + strings.TrimSuffix(name, ".txt"), Lang: lang, Content: content}
	var r observe.Reader
	switch lang {
	case "go":
		r = golang.New().WithData(scanbindLoad(t).ReaderData())
	case "python":
		r = python.New()
	case "java":
		r = java.Reader{}.WithData(scanbindLoad(t).ReaderData())
	default:
		t.Fatalf("no reader for %s", lang)
	}
	obs, err := r.Read(context.Background(), f)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return obs
}

// scanbindArgText returns the text an argument carries when a binding may read
// it: a literal or a resolved constant. Identifiers (as written) are accepted
// only where the parse says the value is a constant name (protocol, curve).
func scanbindArgText(a observe.Arg, parse string) (string, bool) {
	if a.Resolved != "" {
		return a.Resolved, true
	}
	switch a.Kind {
	case observe.ArgLiteral:
		return a.Value, a.Value != ""
	case observe.ArgIdentifier:
		if parse == "protocol" || parse == "curve" {
			return a.Value, true
		}
	}
	return "", false
}

// scanbindEntityFrom applies an entity_from rule to one observation and returns
// the entity id, or "?" when the argument is absent or the name is not known.
func scanbindEntityFrom(kb *knowledge.KB, ef knowledge.ArgRef, o observe.Observation) string {
	// The default and the fallback are what the engine reports when the
	// argument is absent or unreadable.
	or := func(id string) string {
		if id == "" {
			return "?"
		}
		return id
	}
	var arg observe.Arg
	switch o.Kind {
	case observe.KindCall:
		found := false
		for _, a := range o.Args {
			if ef.Name != "" && a.Name == ef.Name {
				arg, found = a, true
			}
		}
		if !found {
			if ef.Arg < 0 || ef.Arg >= len(o.Args) {
				return or(ef.Default)
			}
			arg = o.Args[ef.Arg]
		}
	case observe.KindConfigKey:
		// A config-key observation has one value: argument 0.
		if ef.Arg != 0 || o.Value == "" {
			return "?"
		}
		arg = observe.Arg{Kind: observe.ArgIdentifier, Value: o.Value}
	default:
		return "?"
	}
	text, ok := scanbindArgText(arg, ef.Parse)
	if !ok {
		return or(ef.Fallback)
	}
	text = ef.Prefix + text
	resolve := func(name string) (string, bool) {
		e, ok := kb.Resolve(name)
		return e.ID, ok
	}
	switch ef.Parse {
	case "transformation":
		if id, ok := resolve(text); ok {
			return id
		}
		if id, ok := resolve(strings.SplitN(text, "/", 2)[0]); ok {
			return id
		}
	case "jose-alg":
		if e, ok := kb.ResolveIn("jose", text); ok {
			return e.ID
		}
		if id, ok := resolve(text); ok {
			return id
		}
	case "oid":
		if e, ok := kb.ResolveOID(text); ok {
			return e.ID
		}
	default:
		if id, ok := resolve(text); ok {
			return id
		}
	}
	return or(ef.Fallback)
}

// scanbindHits looks every observation of the wanted kinds up in the bindings
// and returns the sorted, de-duplicated "<binding id>=<entity or ?>" set.
func scanbindHits(kb *knowledge.KB, lang, library string, kinds []string, obs []observe.Observation) []string {
	want := map[string]bool{}
	for _, k := range kinds {
		want[k] = true
	}
	set := map[string]bool{}
	for _, o := range obs {
		if !want[string(o.Kind)] || o.Symbol == "" {
			continue
		}
		for _, b := range kb.BindingsFor(lang, library, o.Symbol) {
			ent := b.Entity
			if b.EntityFrom != nil {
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

func scanbindDiff(want, got []string) string {
	w, g := map[string]bool{}, map[string]bool{}
	for _, s := range want {
		w[s] = true
	}
	for _, s := range got {
		g[s] = true
	}
	var b strings.Builder
	for _, s := range want {
		if !g[s] {
			b.WriteString("\n  missing: " + s)
		}
	}
	for _, s := range got {
		if !w[s] {
			b.WriteString("\n  unexpected: " + s)
		}
	}
	return b.String()
}

func TestScanbindDataLoadsAndValidates(t *testing.T) {
	kb := scanbindLoad(t)
	counts := map[string]int{}
	for _, b := range kb.Bindings() {
		counts[b.Language]++
		if _, ok := kb.Entity(b.Entity); b.Entity != "" && !ok {
			t.Errorf("%s: entity %q does not exist", b.ID, b.Entity)
		}
		if b.Entity != "" {
			for _, p := range b.Tests.Positive {
				if p.Expect != b.Entity && b.EntityFrom == nil {
					t.Errorf("%s: fixed binding has positive snippet expecting %q, not %q", b.ID, p.Expect, b.Entity)
				}
			}
		}
		for _, p := range b.Tests.Positive {
			if _, ok := kb.Entity(p.Expect); !ok && !(p.Expect == "unknown" && b.UnknownReason != "") {
				t.Errorf("%s: positive snippet expects unknown entity %q", b.ID, p.Expect)
			}
		}
		if len(b.Sources) == 0 || b.ReviewBy == "" {
			t.Errorf("%s: sources or review_by missing", b.ID)
		}
	}
	for _, lang := range scanbindLangs {
		if counts[lang] == 0 {
			t.Errorf("no bindings for %s", lang)
		}
		t.Logf("%s: %d bindings", lang, counts[lang])
	}
	for _, id := range []string{"XChaCha20-Poly1305", "Fernet", "Keccak-512", "PBKDF2-HMAC-SHA-256"} {
		if e, ok := kb.Entity(id); !ok || len(e.Sources) == 0 || e.ReviewBy == "" {
			t.Errorf("extra entity %s missing or without sources and review_by", id)
		}
	}
}

func TestScanbindEveryBindingHasFixtures(t *testing.T) {
	kb := scanbindLoad(t)
	for _, lang := range scanbindLangs {
		m := scanbindManifestFor(t, lang)
		inGroup := map[string]string{}
		for _, g := range m.Groups {
			if len(g.Bindings) == 0 {
				t.Errorf("%s/%s: group without bindings", lang, g.ID)
			}
			for _, id := range g.Bindings {
				if prev, dup := inGroup[id]; dup {
					t.Errorf("%s: binding %s is in groups %s and %s", lang, id, prev, g.ID)
				}
				inGroup[id] = g.ID
			}
			for _, f := range []string{g.Positive.File, g.Negative.File} {
				if _, err := os.Stat(filepath.Join("testdata", "bindings", lang, f)); err != nil {
					t.Errorf("%s/%s: fixture %s: %v", lang, g.ID, f, err)
				}
			}
			// Every binding of the group is reached by the positive fixture.
			for _, id := range g.Bindings {
				found := false
				for _, h := range g.Positive.Hits {
					if strings.HasPrefix(h, id+"=") {
						found = true
					}
				}
				if !found {
					t.Errorf("%s/%s: positive fixture does not document binding %s", lang, g.ID, id)
				}
			}
		}
		for _, b := range kb.Bindings() {
			if b.Language != lang {
				continue
			}
			if _, ok := inGroup[b.ID]; !ok {
				t.Errorf("%s: binding %s has no fixture group", lang, b.ID)
			}
			delete(inGroup, b.ID)
		}
		for id := range inGroup {
			t.Errorf("%s: manifest lists %s but no such binding exists", lang, id)
		}
	}
}

func TestScanbindFixtureOutcomes(t *testing.T) {
	kb := scanbindLoad(t)
	for _, lang := range scanbindLangs {
		m := scanbindManifestFor(t, lang)
		for _, g := range m.Groups {
			t.Run(lang+"/"+g.ID, func(t *testing.T) {
				t.Parallel()
				pos := scanbindHits(kb, lang, g.LookupLibrary, g.Kinds, scanbindReadFile(t, lang, g.Positive.File))
				if d := scanbindDiff(g.Positive.Hits, pos); d != "" {
					t.Errorf("positive fixture %s differs from the manifest:%s", g.Positive.File, d)
				}
				neg := scanbindHits(kb, lang, g.LookupLibrary, g.Kinds, scanbindReadFile(t, lang, g.Negative.File))
				if d := scanbindDiff(g.Negative.Hits, neg); d != "" {
					t.Errorf("negative fixture %s differs from the manifest:%s", g.Negative.File, d)
				}
				forbid := map[string]bool{}
				for _, e := range g.Negative.ForbidEntities {
					forbid[e] = true
				}
				for _, h := range neg {
					ent := h[strings.LastIndex(h, "=")+1:]
					if forbid[ent] {
						t.Errorf("negative fixture %s resolved to forbidden entity %s (%s)", g.Negative.File, ent, h)
					}
				}
				// No group binding may resolve in its own negative fixture
				// unless the manifest documents it as unresolved ("?").
				own := map[string]bool{}
				for _, id := range g.Bindings {
					own[id] = true
				}
				for _, h := range g.Negative.Hits {
					i := strings.LastIndex(h, "=")
					if own[h[:i]] && h[i+1:] != "?" {
						t.Errorf("manifest documents a resolved hit of the group's own binding in the negative fixture: %s", h)
					}
				}
			})
		}
	}
}

// The near-miss cases of plan step 6, asserted directly against the lookup API
// so they do not depend on the fixture manifest.
func TestScanbindNearMisses(t *testing.T) {
	kb := scanbindLoad(t)
	entityOf := func(lang, lib, sym string) []string {
		var out []string
		for _, b := range kb.BindingsFor(lang, lib, sym) {
			out = append(out, b.Entity)
		}
		return out
	}
	one := func(lang, lib, sym, want string) {
		t.Helper()
		got := entityOf(lang, lib, sym)
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s %s %s: entities %v, want exactly [%s]", lang, lib, sym, got, want)
		}
	}
	none := func(lang, lib, sym string) {
		t.Helper()
		if got := kb.BindingsFor(lang, lib, sym); len(got) != 0 {
			t.Errorf("%s %s %q must not match, got %d binding(s) (%s)", lang, lib, sym, len(got), got[0].ID)
		}
	}
	// sha512_256 is not SHA-256; sha3 is not sha256.
	one("go", "", "crypto/sha512.Sum512_256", "SHA-512/256")
	one("go", "", "crypto/sha512.New512_256", "SHA-512/256")
	one("go", "", "crypto/sha256.Sum256", "SHA-256")
	one("go", "", "crypto/sha3.Sum256", "SHA3-256")
	one("go", "", "golang.org/x/crypto/sha3.Sum256", "SHA3-256")
	one("go", "", "golang.org/x/crypto/sha3.NewLegacyKeccak256", "Keccak-256")
	one("python", "", "hashlib.sha3_256", "SHA3-256")
	one("python", "", "hashlib.sha256", "SHA-256")
	none("python", "", "hashlib.sha512_256")
	one("python", "", "cryptography.hazmat.primitives.hashes.SHA512_256", "SHA-512/256")
	one("python", "", "cryptography.hazmat.primitives.hashes.SHA3_256", "SHA3-256")
	// crypto/rand.Read and math/rand.Read are different symbols.
	one("go", "", "crypto/rand.Read", "OS-CSPRNG")
	one("go", "", "math/rand.Read", "math/rand")
	// Whole-name lookup: no prefix, suffix, case change or longer name matches.
	for _, b := range kb.Bindings() {
		for _, sym := range []string{b.Symbol + "x", b.Symbol + "_", "x" + b.Symbol, strings.ToUpper(b.Symbol), strings.ToLower(b.Symbol) + "."} {
			if sym == b.Symbol {
				continue
			}
			for _, hit := range kb.BindingsFor(b.Language, "", sym) {
				t.Errorf("symbol %q matched binding %s (%q): lookup must be exact", sym, hit.ID, hit.Symbol)
			}
		}
	}
	// A package or variable merely containing the word cryptography.
	for _, sym := range []string{"mycryptography.hazmat.primitives.hashes.SHA256", "cryptography_utils.hashes.SHA256",
		"fakecryptography.hazmat.primitives.hashes.SHA256", "cryptography", "cryptography.hazmat", "cryptography.hazmat.primitives.hashes.SHA2_256"} {
		none("python", "", sym)
	}
	// pycrypto is not pycryptodome, and Cryptodome is a third namespace.
	const aes = "Crypto.Cipher.AES.new"
	for _, lib := range []string{"pycrypto", "pycryptodome"} {
		one("python", lib, aes, "AES")
	}
	none("python", "pycryptodomex", aes)
	none("python", "pycrypto", "Cryptodome.Cipher.AES.new")
	none("python", "pycryptodome", "Cryptodome.Cipher.AES.new")
	one("python", "pycryptodomex", "Cryptodome.Cipher.AES.new", "AES")
	if got := kb.BindingsFor("python", "", aes); len(got) != 2 {
		t.Errorf("%s without a library filter must give the pycrypto and pycryptodome candidates, got %d", aes, len(got))
	}
	// Modern-only APIs do not exist in the legacy package.
	one("python", "pycryptodome", "Crypto.Cipher.ChaCha20.new", "ChaCha20")
	none("python", "pycrypto", "Crypto.Cipher.ChaCha20.new")
	none("python", "pycrypto", "Crypto.Hash.SHA3_256.new")
	one("python", "pycrypto", "Crypto.Hash.SHA.new", "SHA-1")
	none("python", "pycryptodome", "Crypto.Hash.SHA.new")
	// Java: names are matched whole, qualified symbols only.
	one("java", "", "java.security.MessageDigest.getInstance", "")
	none("java", "", "MessageDigest.getInstance2")
	none("java", "", "org.bouncycastle.crypto.digests.SHA512tDigest")
	// Go struct field with the right name in another package.
	none("go", "", "example.com/mytls.Config.MinVersion")
}

func TestScanbindEntityFromOutcomes(t *testing.T) {
	kb := scanbindLoad(t)
	lit := func(v string) observe.Arg {
		return observe.Arg{Kind: observe.ArgLiteral, Value: v, LitType: observe.LitString}
	}
	call := func(args ...observe.Arg) observe.Observation {
		return observe.Observation{Kind: observe.KindCall, Args: args}
	}
	cases := []struct {
		name string
		ef   knowledge.ArgRef
		obs  observe.Observation
		want string
	}{
		{"sha-512/256 is its own entity", knowledge.ArgRef{Arg: 0, Parse: "name"}, call(lit("SHA-512/256")), "SHA-512/256"},
		{"sha512_256 spelling", knowledge.ArgRef{Arg: 0, Parse: "name"}, call(lit("sha512_256")), "SHA-512/256"},
		{"sha3_256 is not sha256", knowledge.ArgRef{Arg: 0, Parse: "name"}, call(lit("sha3_256")), "SHA3-256"},
		{"longer name is not searched", knowledge.ArgRef{Arg: 0, Parse: "name"}, call(lit("my-sha256-wrapper")), "?"},
		{"missing argument", knowledge.ArgRef{Arg: 2, Parse: "name"}, call(lit("md5")), "?"},
		{"unresolved identifier", knowledge.ArgRef{Arg: 0, Parse: "name"}, call(observe.Arg{Kind: observe.ArgIdentifier, Value: "SHA256"}), "?"},
		{"transformation split", knowledge.ArgRef{Arg: 0, Parse: "transformation"}, call(lit("DESede/CBC/PKCS5Padding")), "3DES"},
		{"resolved constant", knowledge.ArgRef{Arg: 0, Parse: "transformation"},
			call(observe.Arg{Kind: observe.ArgExpression, Value: `"AES/" + MODE`, Resolved: "AES/CBC/PKCS5Padding", Provenance: "const MODE at x:1"}), "AES-CBC"},
		{"jose none is scoped", knowledge.ArgRef{Arg: 0, Parse: "jose-alg"}, call(lit("none")), "JWS-none"},
	}
	for _, c := range cases {
		if got := scanbindEntityFrom(kb, c.ef, c.obs); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
