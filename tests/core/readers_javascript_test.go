package core_test

import (
	"context"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/js"
	"testing"
)

func TestJsreaderCorpus(t *testing.T) { creaderCorpus(t, "javascript", "javascript", js.Reader{}) }
func TestJsreaderTemplateHole(t *testing.T) {
	o, e := observe.Checked(js.Reader{}).Read(context.Background(), observe.File{Path: "a.js", Lang: "javascript", Content: []byte("const s = `prose ${Api.use(1)}`;")})
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, x := range o {
		if x.Kind == observe.KindCall && x.Symbol == "Api.use" {
			found = true
		}
	}
	if !found {
		t.Fatalf("template call missing: %+v", o)
	}
}
func TestJsreaderRequireAlias(t *testing.T) {
	o, e := observe.Checked(js.Reader{}).Read(context.Background(), observe.File{Path: "a.js", Lang: "javascript", Content: []byte("const api = require('thing'); api.f(1);")})
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range o {
		if x.Kind == observe.KindCall && x.Symbol == "thing.f" {
			return
		}
	}
	t.Fatalf("require alias missing: %+v", o)
}
func TestJsreaderIdiom(t *testing.T) {
	src := []byte("import { createHash as ch } from 'node:crypto'; const c = require('crypto'); function f(){ ch('md5').update(x); c.createCipheriv('aes-128-ecb', k, null); }")
	o, e := observe.Checked(js.Reader{}).Read(context.Background(), observe.File{Path: "a.js", Lang: "javascript", Content: src})
	if e != nil {
		t.Fatal(e)
	}
	creaderExact(t, o, observe.KindImport, "node:crypto.createHash", 1)
	creaderExact(t, o, observe.KindImport, "crypto", 1)
	creaderExact(t, o, observe.KindCall, "node:crypto.createHash", 1)
	creaderExact(t, o, observe.KindCall, "node:crypto.createHash().update", 1)
	creaderExact(t, o, observe.KindCall, "crypto.createCipheriv", 1)
	for _, x := range o {
		if x.Kind == observe.KindLiteral || x.Kind == observe.KindConfigKey && x.Symbol == "c" {
			t.Fatalf("noise: %+v", x)
		}
		if x.Kind == observe.KindCall && x.Function != "f" {
			t.Fatalf("wrong function: %+v", x)
		}
	}
}
