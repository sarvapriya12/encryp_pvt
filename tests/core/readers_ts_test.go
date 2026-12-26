package core_test

import (
	"context"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/ts"
	"testing"
)

func TestTsreaderCorpus(t *testing.T) { creaderCorpus(t, "typescript", "typescript", ts.Reader{}) }
func TestTsreaderImportAlias(t *testing.T) {
	o, e := observe.Checked(ts.Reader{}).Read(context.Background(), observe.File{Path: "a.ts", Lang: "typescript", Content: []byte("import { f as g } from 'thing'; g(1);")})
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range o {
		if x.Kind == observe.KindCall && x.Symbol == "thing.f" {
			return
		}
	}
	t.Fatalf("import alias missing: %+v", o)
}
func TestTsreaderTypeAnnotation(t *testing.T) {
	o, e := observe.Checked(ts.Reader{}).Read(context.Background(), observe.File{Path: "a.ts", Lang: "typescript", Content: []byte("const x: Buffer = value;")})
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range o {
		if x.Kind == observe.KindLiteral && x.Value == "Buffer" {
			t.Fatalf("type observed as literal: %+v", o)
		}
	}
}

func TestTsreaderIdiom(t *testing.T) {
	src := []byte("import type { X } from 'types'; import { createHash as ch } from 'crypto'; function f(x: string): string; function f(x: string) { return ch('sha1').update(x); }")
	o, e := observe.Checked(ts.Reader{}).Read(context.Background(), observe.File{Path: "a.ts", Lang: "typescript", Content: src})
	if e != nil {
		t.Fatal(e)
	}
	creaderExact(t, o, observe.KindImport, "types.X", 0)
	creaderExact(t, o, observe.KindImport, "crypto.createHash", 1)
	creaderExact(t, o, observe.KindCall, "f", 0)
	creaderExact(t, o, observe.KindCall, "crypto.createHash", 1)
	creaderExact(t, o, observe.KindCall, "crypto.createHash().update", 1)
	for _, x := range o {
		if x.Kind == observe.KindLiteral || x.Kind == observe.KindConfigKey {
			t.Fatalf("noise: %+v", x)
		}
	}
}
