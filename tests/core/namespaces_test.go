package core_test

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func nsFS(body string) fstest.MapFS {
	fsys := knFS(knEnt("A", "hash", ""), "")
	fsys["namespaces.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,"namespaces":[` + body + `]}`)}
	return fsys
}

const nsGood = `{"id":"go-crypto-ecdsa","language":"go","prefix":"crypto/ecdsa","inert":["crypto/ecdsa.PublicKey.Equal"],"sources":[` + knSrc + `],"review_by":"2027-06-14","tests":{"positive":[{"code":"import \"crypto/ecdsa\"\nfunc f(d []byte) { _, _ = ecdsa.ParseRawPrivateKey(nil, d) }","expect":"unmodeled"}],"negative":[{"code":"ecdsa.ParseRawPrivateKey(nil, d)","expect":"none"}]}}`

func TestNamespacesDataValidation(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(nsFS(nsGood))
	if err != nil {
		t.Fatalf("good data: %v", err)
	}
	if got := kb.Namespaces(); len(got) != 1 || got[0].ID != "go-crypto-ecdsa" {
		t.Fatalf("namespaces = %+v", got)
	}
	r := func(old, new string) string { return strings.Replace(nsGood, old, new, 1) }
	bad := map[string]string{
		"no id":           r(`"id":"go-crypto-ecdsa",`, ``),
		"dup id":          nsGood + "," + r(`"prefix":"crypto/ecdsa"`, `"prefix":"crypto/rsa"`),
		"bad lang":        r(`"language":"go"`, `"language":"cobol"`),
		"empty prefix":    r(`"prefix":"crypto/ecdsa"`, `"prefix":""`),
		"space prefix":    r(`"prefix":"crypto/ecdsa"`, `"prefix":"crypto ecdsa"`),
		"dup lang+prefix": nsGood + "," + r(`"id":"go-crypto-ecdsa"`, `"id":"go-crypto-ecdsa-2"`),
		"empty inert":     r(`"crypto/ecdsa.PublicKey.Equal"`, `""`),
		"inert outside":   r(`"crypto/ecdsa.PublicKey.Equal"`, `"crypto/rsa.PublicKey.Equal"`),
		"no positive":     r(`"positive":[{"code":"import \"crypto/ecdsa\"\nfunc f(d []byte) { _, _ = ecdsa.ParseRawPrivateKey(nil, d) }","expect":"unmodeled"}]`, `"positive":[]`),
		"no negative":     r(`"negative":[{"code":"ecdsa.ParseRawPrivateKey(nil, d)","expect":"none"}]`, `"negative":[]`),
		"bad pos expect":  r(`"expect":"unmodeled"`, `"expect":"AES"`),
		"bad neg expect":  r(`"expect":"none"`, `"expect":"unmodeled"`),
		"no sources":      r(`"sources":[`+knSrc+`]`, `"sources":[]`),
		"bad review_by":   r(`"review_by":"2027-06-14"`, `"review_by":"soon"`),
		"unknown field":   r(`"prefix":"crypto/ecdsa"`, `"prefix":"crypto/ecdsa","extra":1`),
	}
	for name, body := range bad {
		if _, err := knowledge.Load(nsFS(body)); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestNamespacesShippedSnippets(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	nss := kb.Namespaces()
	if len(nss) == 0 {
		t.Fatal("expected shipped namespaces")
	}
	seen := map[string]bool{}
	for _, ns := range nss {
		seen[ns.Language+"|"+ns.Prefix] = true
		if ns.Language == "c" || ns.Language == "cpp" {
			t.Errorf("C/C++ namespace must not be present: %+v", ns)
		}
	}
	for _, want := range []string{
		"go|crypto/ecdsa", "go|crypto/tls", "go|golang.org/x/crypto", "go|golang.org/x/oauth2",
		"java|javax.crypto", "java|java.security.Signature", "java|org.bouncycastle.crypto",
		"python|cryptography.hazmat", "python|Crypto", "python|Cryptodome", "python|nacl",
		"python|hashlib", "python|hmac", "python|jwt", "python|jose", "python|fido2", "python|webauthn",
		"javascript|crypto", "typescript|crypto",
	} {
		if !seen[want] {
			t.Errorf("missing required starting namespace %s", want)
		}
	}

	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	readers := scan.DefaultReaders()
	for _, ns := range nss {
		for i, s := range ns.Tests.Positive {
			obs, err := readers.Read(context.Background(), observe.File{Path: "sample", Lang: ns.Language, Content: []byte(s.Code)})
			if err != nil {
				t.Fatalf("%s positive[%d]: %v", ns.ID, i, err)
			}
			leads := engine.LeadsFile(obs)
			if len(leads) == 0 {
				t.Errorf("%s positive[%d] (%q): got 0 unmodeled leads, want >= 1 (obs=%+v)", ns.ID, i, s.Code, obs)
			}
		}
		for i, s := range ns.Tests.Negative {
			obs, err := readers.Read(context.Background(), observe.File{Path: "sample", Lang: ns.Language, Content: []byte(s.Code)})
			if err != nil {
				t.Fatalf("%s negative[%d]: %v", ns.ID, i, err)
			}
			leads := engine.LeadsFile(obs)
			if len(leads) != 0 {
				t.Errorf("%s negative[%d] (%q): got %+v, want none", ns.ID, i, s.Code, leads)
			}
		}
	}
}

func TestUnmodeledLeadsAcceptance(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	readers := scan.DefaultReaders()

	runLeads := func(lang, path, code string) []finding.Lead {
		obs, err := readers.Read(context.Background(), observe.File{Path: path, Lang: lang, Content: []byte(code)})
		if err != nil {
			t.Fatal(err)
		}
		return engine.LeadsFile(obs)
	}

	// 1. Import-gated unbound function -> one lead with first line and count.
	leads := runLeads("python", "app.py", "import hashlib\nhashlib.foo()\nhashlib.foo()\n")
	if len(leads) != 1 || leads[0].Kind != finding.LeadUnmodeledCall || leads[0].Symbol != "hashlib.foo" ||
		leads[0].Line != 2 || leads[0].Count != 2 || leads[0].Algorithm != "" {
		t.Fatalf("import-gated unbound python call: got %+v", leads)
	}

	// 2. Bound call -> none.
	if got := runLeads("python", "app.py", "import hashlib\nhashlib.md5(b'x')\n"); len(got) != 0 {
		t.Errorf("bound python call produced leads: %+v", got)
	}
	if got := runLeads("go", "app.go", "package p\nimport \"crypto/ecdsa\"\nfunc f() { _, _ = ecdsa.GenerateKey(nil, nil) }\n"); len(got) != 0 {
		t.Errorf("bound go call produced leads: %+v", got)
	}

	// 3. hashlib.foo() without import hashlib -> none.
	if got := runLeads("python", "app.py", "hashlib.foo()\n"); len(got) != 0 {
		t.Errorf("unimported hashlib.foo() produced leads: %+v", got)
	}

	// 4. Whole-segment prefix rule: hashlib_extra.foo() must not match hashlib.
	if got := runLeads("python", "app.py", "import hashlib_extra\nhashlib_extra.foo()\n"); len(got) != 0 {
		t.Errorf("prefix substring matched non-segment: %+v", got)
	}

	// 5. Inert symbol -> none.
	if got := runLeads("go", "app.go", "package p\nimport \"crypto/ecdsa\"\nfunc f(a, b ecdsa.PublicKey) { _ = ecdsa.PublicKey.Equal(a, b) }\n"); len(got) != 0 {
		t.Errorf("inert symbol produced leads: %+v", got)
	}

	// 6. Observations with Via != "" must not produce unmodeled leads.
	viaObs := []observe.Observation{
		{Kind: observe.KindImport, Lang: "python", File: "a.py", Line: 1, Symbol: "hashlib"},
		{Kind: observe.KindCall, Lang: "python", File: "a.py", Line: 2, Symbol: "hashlib.foo", Via: "wrapper w"},
	}
	if got := engine.LeadsFile(viaObs); len(got) != 0 {
		t.Errorf("Via != \"\" observation produced leads: %+v", got)
	}

	// 7. Run integration: Stats.Unmodeled, PathPrefix, and no change to findings.
	dir := scanengTree(t, map[string]string{
		"a.py": "import hashlib\nhashlib.foo()\nhashlib.foo()\nhashlib.md5(b'x')\n",
		"b.py": "hashlib.foo()\n",
	})
	res, err := scan.Run(context.Background(), dir, kb, readers, scan.Options{
		PathPrefix: "sub",
		NoSignals:  true,
		Walk:       walk.Options{Git: walk.GitOff},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatal(err)
	}
	if res.Stats.Unmodeled != 2 {
		t.Errorf("Stats.Unmodeled = %d, want 2", res.Stats.Unmodeled)
	}
	if res.Stats.Total != 1 || res.Document.Findings[0].Algorithm != "MD5" {
		t.Errorf("findings changed unexpectedly: %+v", res.Document.Findings)
	}
	if len(res.Document.Leads) != 1 || res.Document.Leads[0].File != "sub/a.py" || res.Document.Leads[0].Count != 2 {
		t.Errorf("leads = %+v", res.Document.Leads)
	}
}
