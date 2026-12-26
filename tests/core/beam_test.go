package core_test

import (
	"context"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestModuleAtomCalls(t *testing.T) {
	for _, tc := range []struct {
		name, ext, source, algorithm, status string
		bits                                 int
	}{
		{"erlang-hash", ".erl", "f() -> crypto:hash(md5, X).", "MD5", finding.StatusResolved, 0},
		{"elixir-hash", ".ex", "def f(x), do: :crypto.hash(:md5, x)", "MD5", finding.StatusResolved, 0},
		{"erlang-cipher", ".erl", "f() -> crypto:crypto_one_time(aes_128_ecb, K, X, true).", "AES", finding.StatusResolved, 128},
		{"elixir-cipher", ".ex", "def f(x), do: :crypto.crypto_one_time(:aes_128_ecb, k, x, true)", "AES", finding.StatusResolved, 128},
		{"erlang-rsa", ".erl", "f() -> crypto:generate_key(rsa, {1024, 65537}).", "RSA", finding.StatusResolved, 1024},
		{"elixir-rsa", ".ex", "def f, do: :crypto.generate_key(:rsa, {1024, 65537})", "RSA", finding.StatusResolved, 1024},
		{"erlang-variable", ".erl", "f(Alg) -> crypto:hash(Alg, X).", "", finding.StatusUnknown, 0},
		{"elixir-variable", ".ex", "def f(alg), do: :crypto.hash(alg, x)", "", finding.StatusUnknown, 0},
		{"erlang-unknown-atom", ".erl", "f() -> crypto:hash(sha999, X).", "", finding.StatusUnknown, 0},
		{"elixir-unknown-atom", ".ex", "def f(x), do: :crypto.hash(:sha999, x)", "", finding.StatusUnknown, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{"sample" + tc.ext: tc.source}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range res.Document.Findings {
				if f.Status == tc.status && f.Algorithm == tc.algorithm && (tc.bits == 0 || f.KeyBits == tc.bits) {
					return
				}
			}
			t.Fatalf("want %s %s %d; findings: %+v", tc.status, tc.algorithm, tc.bits, res.Document.Findings)
		})
	}
}

func TestModuleAtomFixtures(t *testing.T) {
	for _, tc := range []struct{ lang, ext string }{{"erlang", ".erl"}, {"elixir", ".ex"}} {
		t.Run(tc.lang, func(t *testing.T) {
			m := scanbindManifestFor(t, tc.lang)
			for _, group := range m.Groups {
				scanFixture := func(name string) []finding.Finding {
					src := mustReadFixture(t, tc.lang, name)
					res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{"sample" + tc.ext: string(src)}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true})
					if err != nil {
						t.Fatal(err)
					}
					return res.Document.Findings
				}
				positive := scanFixture(group.Positive.File)
				for _, hit := range group.Positive.Hits {
					id, want, ok := strings.Cut(hit, "=")
					if !ok {
						t.Fatalf("bad hit %q", hit)
					}
					matched := false
					for _, f := range positive {
						name := f.Algorithm
						if f.Mode != "" {
							name += "-" + f.Mode
						}
						if f.Rule == id && f.Status == finding.StatusResolved && name == want {
							matched = true
						}
					}
					if !matched {
						t.Errorf("missing %s; findings: %+v", hit, positive)
					}
				}
				if negative := scanFixture(group.Negative.File); len(negative) != 0 {
					t.Fatalf("negative fixture: %+v", negative)
				}
			}
		})
	}
}

func TestModuleAtomGuards(t *testing.T) {
	for _, tc := range []struct{ name, ext, source string }{
		{"erlang-bare", ".erl", "f() -> hash(md5, X)."},
		{"erlang-shadow", ".erl", "-module(crypto).\nf() -> crypto:hash(md5, X)."},
		{"erlang-comment", ".erl", "% crypto:hash(md5, X)."},
		{"elixir-bare", ".ex", "def f(x), do: hash(:md5, x)"},
		{"elixir-variable", ".ex", "def f(x), do: crypto.hash(:md5, x)"},
		{"elixir-shadow", ".ex", "defmodule Crypto do\n  def f(x), do: :crypto.hash(:md5, x)\nend"},
		{"elixir-atom-shadow", ".ex", "defmodule :crypto do\n  def f(x), do: :crypto.hash(:md5, x)\nend"},
		{"elixir-comment", ".ex", "# :crypto.hash(:md5, x)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{"sample" + tc.ext: tc.source}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Document.Findings) != 0 {
				t.Fatalf("false match: %+v", res.Document.Findings)
			}
		})
	}
}
