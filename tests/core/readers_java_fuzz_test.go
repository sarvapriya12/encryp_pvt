package core_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/java"
)

// FuzzJavareaderRead feeds arbitrary bytes to the Java reader (parser path
// when the tree-sitter tag is set, tokenizer otherwise, plus the tokenizer
// forced through a tiny parse cap). It must never panic, never hang, return
// no error for a live context, and produce valid, ordered observations.
func FuzzJavareaderRead(f *testing.F) {
	for _, s := range []string{
		"",
		"\xef\xbb\xbf",
		"class A {}",
		"class A {\r\n void f() { Cipher.getInstance(\"AES/ECB/PKCS5Padding\"); }\r\n}\r\n",
		"\xef\xbb\xbfpackage p; import static a.B.*; class A { static final String M = \"x\" + N; static final String N = M; }",
		"class A { void f() { g(\"a\xffb\"); } } // \xfe",
		"class A { String s = \"\"\"\n  hi \\u00 \\\n  \"\"\"; char c = '\\u0041'; }",
		"class A { Runnable r = () -> true; java.util.function.Supplier<Boolean> s = () -> { return false; }; }",
		"class A { void f() { new Object() { void g() { h(1); } }.g(); } enum E { A(\"x\"), B { } } record R(int a) { R { x(); } } }",
		"binary\x00\x01\x02",
		"/* unterminated",
		"class A { String s = \"unterminated",
		"class { ( ) ) } } {{{ ((( new new . . . -> -> :: <<<>>>",
		"@interface I { String v() default \"d\"; } @I(v = \"x\") class B {}",
	} {
		f.Add([]byte(s))
	}
	if b, err := os.ReadFile(filepath.Join("..", "..", "_workspace", "test_repos", "java", "src", "main", "java", "fx", "Ciphers.java")); err == nil {
		f.Add(b)
	}
	f.Add([]byte(javareaderSample))

	f.Fuzz(func(t *testing.T, data []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		file := observe.File{Path: "src/A.java", Lang: "java", Content: data}
		for _, r := range []java.Reader{{}, {MaxParseBytes: 1}} {
			res, err := r.ReadResult(ctx, file)
			if err != nil {
				t.Fatalf("ReadResult: %v", err)
			}
			prev := observe.Observation{}
			for i, o := range res.Observations {
				if verr := o.Validate(); verr != nil {
					t.Fatalf("observation %d invalid: %v", i, verr)
				}
				if o.File != file.Path || o.Lang != "java" {
					t.Fatalf("observation %d mislabelled: %+v", i, o)
				}
				if i > 0 && observe.Less(o, prev) {
					t.Fatalf("observations out of order at %d", i)
				}
				prev = o
			}
		}
	})
}
