package core_test

import (
	"context"
	"testing"

	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

// Each vocabulary reuse must have an imported hit and two no-import misses.
func TestLexicalCallSyntaxImportGuards(t *testing.T) {
	for _, tc := range []struct {
		lang, ext, positive, negative, shadow, algorithm string
	}{
		{"fsharp", ".fs", "open System.Security.Cryptography\nlet h = MD5.Create()", "open Other\nlet h = MD5.Create()", "module MD5\nlet h = MD5.Create()", "MD5"},
		{"vb", ".vb", "Imports System.Security.Cryptography\nModule M\nDim h = MD5.Create()\nEnd Module", "Imports Other\nModule M\nDim h = MD5.Create()\nEnd Module", "Module MD5\nDim h = MD5.Create()\nEnd Module", "MD5"},
		{"powershell", ".ps1", "using namespace System.Security.Cryptography\n$h = [System.Security.Cryptography.MD5]::Create()", "using namespace Other\n$h = [System.Security.Cryptography.MD5]::Create()", "class MD5 {}\n$h = [MD5]::Create()", "MD5"},
		{"clojure", ".clj", "(import '[java.security MessageDigest])\n(MessageDigest/getInstance \"MD5\")", "(import '[my.app MessageDigest])\n(MessageDigest/getInstance \"MD5\")", "(defrecord MessageDigest [])\n(MessageDigest/getInstance \"MD5\")", "MD5"},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			for _, sample := range []struct {
				name, src string
				want      bool
			}{{"positive", tc.positive, true}, {"negative", tc.negative, false}, {"shadow", tc.shadow, false}} {
				t.Run(sample.name, func(t *testing.T) {
					res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{"sample" + tc.ext: sample.src}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true})
					if err != nil {
						t.Fatal(err)
					}
					got := false
					for _, f := range res.Document.Findings {
						if f.Algorithm == tc.algorithm && f.Status == "resolved" {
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

func TestLexicalCallSyntaxConstructors(t *testing.T) {
	for _, tc := range []struct{ file, src, algorithm string }{
		{"sample.fs", "open System.Security.Cryptography\nlet a = new AesManaged()", "AES"},
		{"sample.vb", "Imports System.Security.Cryptography\nDim a = New AesManaged()", "AES"},
		{"sample.ps1", "using namespace System.Security.Cryptography\n$a = [System.Security.Cryptography.AesManaged]::new()", "AES"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{tc.file: tc.src}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range res.Document.Findings {
				if f.Algorithm == tc.algorithm && f.Status == "resolved" {
					return
				}
			}
			t.Fatalf("constructor did not resolve %s: %+v", tc.algorithm, res.Document.Findings)
		})
	}
}

func TestLexicalClojureParenthesizedImport(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      bool
	}{
		{"import", "(ns app (:import (java.security MessageDigest)))\n(MessageDigest/getInstance \"MD5\")", true},
		{"comment", "; (import '[java.security MessageDigest])\n(MessageDigest/getInstance \"MD5\")", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{"sample.clj": tc.src}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true})
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, f := range res.Document.Findings {
				if f.Algorithm == "MD5" && f.Status == "resolved" {
					got = true
				}
			}
			if got != tc.want {
				t.Fatalf("resolved MD5 = %v; findings: %+v", got, res.Document.Findings)
			}
		})
	}
}
