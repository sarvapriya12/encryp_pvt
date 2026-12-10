package core_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/score"
)

// Each new binding group has a live positive and a lookalike negative. The
// reader and matcher run together, so a symbol merely present in a comment or
// a similarly named API cannot pass by substring matching.
func TestMoreBindingsFixtures(t *testing.T) {
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	cases := []struct {
		lang string
		want string
	}{
		{"c", "AES"}, {"cpp", "SHA-256"}, {"javascript", "SHA3-256"},
		{"typescript", "SHA-256"}, {"rust", "SHA-256"},
		{"csharp", "SHA-256"}, {"config", "HMAC-SHA-256"},
	}
	for _, tc := range cases {
		t.Run(tc.lang, func(t *testing.T) {
			read := func(side string) []finding.Finding {
				t.Helper()
				name := filepath.Join("testdata", "bindings", tc.lang, "stage09."+side+".txt")
				body, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				obs, err := scan.DefaultReaders().Read(context.Background(), observe.File{Path: "fixture/" + tc.lang + ".txt", Lang: tc.lang, Content: body})
				if err != nil {
					t.Fatal(err)
				}
				return engine.MatchFile(obs, "normal")
			}
			pos := read("pos")
			found := false
			for _, f := range pos {
				if f.Status == finding.StatusResolved && f.Algorithm == tc.want {
					found = true
				}
			}
			if !found {
				t.Errorf("positive fixture: no %s finding: %+v", tc.want, pos)
			}
			if neg := read("neg"); len(neg) != 0 {
				t.Errorf("lookalike negative produced findings: %+v", neg)
			}
		})
	}
}

func TestMoreBindingsNearMisses(t *testing.T) {
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := kb.Resolve("SHA3-256"); !ok {
		t.Fatal("SHA3-256 missing")
	}
	if e, ok := kb.Resolve("Keccak-256"); !ok || e.ID != "Keccak-256" {
		t.Fatalf("Keccak-256 resolved to %+v, %v", e, ok)
	}
	ecb := kb.BindingsFor("c", "", "EVP_aes_128_ecb")
	cbc := kb.BindingsFor("c", "", "EVP_aes_128_cbc")
	if len(ecb) != 1 || len(cbc) != 1 || ecb[0].Entity != "AES-ECB" || cbc[0].Entity != "AES-CBC" {
		t.Fatalf("ECB and CBC conflated: ecb=%+v cbc=%+v", ecb, cbc)
	}
	for _, name := range []string{"pycrypto", "pycryptodome"} {
		if e, ok := kb.Resolve(name); !ok || e.ID != name {
			t.Fatalf("%q resolved to %+v, %v", name, e, ok)
		}
	}
}

func TestMoreManifestDependenciesAreMentions(t *testing.T) {
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	read := func(side string) []finding.Finding {
		t.Helper()
		body, err := os.ReadFile(filepath.Join("testdata", "bindings", "manifest", "stage09."+side+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		obs, err := scan.DefaultReaders().Read(context.Background(), observe.File{Path: "requirements.txt", Lang: "manifest", Content: body})
		if err != nil {
			t.Fatal(err)
		}
		return engine.MatchFile(obs, "normal")
	}
	pos := read("pos")
	if len(pos) != 2 || pos[0].Algorithm != "pycrypto" || pos[1].Algorithm != "pycryptodome" {
		t.Fatalf("distinct packages: %+v", pos)
	}
	for _, f := range pos {
		if f.Evidence != "mentioned" || f.Primitive != "library" {
			t.Errorf("dependency claimed usage: %+v", f)
		}
	}
	if neg := read("neg"); len(neg) != 0 {
		t.Errorf("unrelated package: %+v", neg)
	}
}

func TestMorePEMCorpusScore(t *testing.T) {
	tr := scoreRealCorpus(t)
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), filepath.Join(scoreCorpusDir(), "pem"), kb, scan.DefaultReaders(), scan.Options{PathPrefix: "pem"})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := score.Score(tr, &res.Document, score.Options{Resolver: score.KBResolver{KB: kb}})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range rep.ByLanguage {
		if g.Name == "pem" {
			if g.TP != 7 || g.FP != 0 || g.FN != 0 {
				t.Fatalf("PEM score: %+v", g)
			}
			return
		}
	}
	t.Fatal("PEM directory missing from score")
}
