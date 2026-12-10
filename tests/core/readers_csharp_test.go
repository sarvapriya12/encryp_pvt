package core_test

import (
	"context"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/csharp"
	"testing"
)

func TestCsreaderCorpus(t *testing.T) { creaderCorpus(t, "csharp", "csharp", csharp.Reader{}) }
func TestCsreaderInterpolation(t *testing.T) {
	o, e := observe.Checked(csharp.Reader{}).Read(context.Background(), observe.File{Path: "a.cs", Lang: "csharp", Content: []byte("var s = $\"prose {Api.Use(1)}\";")})
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, x := range o {
		if x.Kind == observe.KindCall && x.Symbol == "Api.Use" {
			found = true
		}
	}
	if !found {
		t.Fatalf("interpolation call missing: %+v", o)
	}
}
func TestCsreaderIdiom(t *testing.T) {
	src := []byte("using System.Security.Cryptography; class A { void F(){ var h = MD5.Create(); var a = new AesManaged{ Mode = CipherMode.ECB }; } }")
	o, e := observe.Checked(csharp.Reader{}).Read(context.Background(), observe.File{Path: "a.cs", Lang: "csharp", Content: src})
	if e != nil {
		t.Fatal(e)
	}
	creaderExact(t, o, observe.KindImport, "System.Security.Cryptography", 1)
	creaderExact(t, o, observe.KindCall, "MD5.Create", 1)
	creaderExact(t, o, observe.KindCall, "AesManaged", 1)
	creaderExact(t, o, observe.KindConfigKey, "Mode", 1)
	for _, x := range o {
		if x.Kind == observe.KindLiteral || x.Kind == observe.KindConfigKey && x.Symbol == "h" {
			t.Fatalf("noise: %+v", x)
		}
		if x.Kind == observe.KindCall && x.Function != "F" {
			t.Fatalf("wrong function: %+v", x)
		}
	}
}
