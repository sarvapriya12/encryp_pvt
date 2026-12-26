package core_test

import (
	"context"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/rust"
	"testing"
)

func TestRustreaderCorpus(t *testing.T) { creaderCorpus(t, "rust", "rust", rust.Reader{}) }
func TestRustreaderUseAlias(t *testing.T) {
	o, e := observe.Checked(rust.Reader{}).Read(context.Background(), observe.File{Path: "a.rs", Lang: "rust", Content: []byte("use thing::{Thing as T}; fn f(){ T::new(); }")})
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range o {
		if x.Kind == observe.KindCall && x.Symbol == "thing::Thing::new" {
			return
		}
	}
	t.Fatalf("use alias missing: %+v", o)
}

func TestRustreaderIdiom(t *testing.T) {
	src := []byte("use ring::digest as d;\nfn f(x:&[u8]) {\n let h = d::digest(&d::SHA256, x);\n let m = md5::compute(x);\n // sha1::Sha1::new();\n println!(\"{}\", f(x));\n}\n")
	o, e := observe.Checked(rust.Reader{}).Read(context.Background(), observe.File{Path: "a.rs", Lang: "rust", Content: src})
	if e != nil {
		t.Fatal(e)
	}
	creaderExact(t, o, observe.KindImport, "ring::digest", 1)
	creaderExact(t, o, observe.KindCall, "ring::digest::digest", 1)
	creaderExact(t, o, observe.KindCall, "md5::compute", 1)
	creaderExact(t, o, observe.KindCall, "f", 1)
	for _, x := range o {
		if x.Kind == observe.KindLiteral || x.Kind == observe.KindConfigKey {
			t.Fatalf("noise: %+v", x)
		}
		if x.Kind == observe.KindCall && x.Function != "f" {
			t.Fatalf("wrong function: %+v", x)
		}
	}
	for _, x := range o {
		if x.Kind == observe.KindImport && x.Symbol == "ring::digest" && x.Value != "d" {
			t.Fatalf("alias: %+v", x)
		}
	}
}

// A turbofish that is followed by more path, not by a call, is still one call:
// Hkdf::<Sha256>::new(...) and cbc::Encryptor::<Aes256>::new(...) were dropped.
func TestRustreaderTurbofishThenPath(t *testing.T) {
	src := []byte("use hkdf::Hkdf;\nuse sha2::Sha256;\nfn f(k:&[u8]) {\n let h = Hkdf::<Sha256>::new(None, k);\n let e = cbc::Encryptor::<Aes256>::new(k, k);\n let v = Vec::<u8>::new();\n let ok = a < b && c > d;\n}\n")
	o, e := observe.Checked(rust.Reader{}).Read(context.Background(), observe.File{Path: "a.rs", Lang: "rust", Content: src})
	if e != nil {
		t.Fatal(e)
	}
	creaderExact(t, o, observe.KindCall, "hkdf::Hkdf::<Sha256>::new", 1)
	creaderExact(t, o, observe.KindCall, "cbc::Encryptor::<Aes256>::new", 1)
	creaderExact(t, o, observe.KindCall, "Vec::<u8>::new", 1)
}
