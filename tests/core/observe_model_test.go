package core_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"encrypinv/internal/core/observe"
)

func observeGoodCall() observe.Observation {
	return observe.Observation{
		Kind: observe.KindCall, Lang: "java", File: "src/main/java/fx/Ciphers.java", Line: 13, Col: 16,
		Function: "ecb", Symbol: "javax.crypto.Cipher.getInstance",
		Args: []observe.Arg{{Kind: observe.ArgLiteral, Value: "AES/ECB/PKCS5Padding", LitType: observe.LitString}},
		Raw:  `Cipher.getInstance("AES/ECB/PKCS5Padding")`,
	}
}

func TestObserveKindsAreValidAndDistinct(t *testing.T) {
	t.Parallel()
	want := []string{"call", "import", "literal", "constant", "config-key", "dependency", "pem", "reference", "definition", "assignment"}
	if len(observe.Kinds) != len(want) {
		t.Fatalf("Kinds has %d entries, want %d", len(observe.Kinds), len(want))
	}
	for i, k := range observe.Kinds {
		if string(k) != want[i] || !k.Valid() {
			t.Errorf("Kinds[%d] = %q valid=%v, want %q valid", i, k, k.Valid(), want[i])
		}
	}
	for _, bad := range []observe.Kind{"", "Call", "calls", "secret"} {
		if bad.Valid() {
			t.Errorf("kind %q must be invalid", bad)
		}
	}
	for _, k := range []observe.ArgKind{observe.ArgLiteral, observe.ArgIdentifier, observe.ArgExpression, observe.ArgUnknown} {
		if !k.Valid() {
			t.Errorf("arg kind %q must be valid", k)
		}
	}
	if observe.ArgKind("string").Valid() || observe.LitType("int").Valid() || observe.LitType("").Valid() {
		t.Error("unknown arg kind or literal type accepted")
	}
}

func TestObserveValidate(t *testing.T) {
	t.Parallel()
	mut := func(f func(o *observe.Observation)) observe.Observation {
		o := observeGoodCall()
		f(&o)
		return o
	}
	tests := []struct {
		name    string
		o       observe.Observation
		wantErr string // substring; empty means valid
	}{
		{"good call", observeGoodCall(), ""},
		{"bad kind", mut(func(o *observe.Observation) { o.Kind = "secret" }), "invalid kind"},
		{"no lang", mut(func(o *observe.Observation) { o.Lang = "" }), "empty lang"},
		{"no file", mut(func(o *observe.Observation) { o.File = "" }), "empty file"},
		{"backslash path", mut(func(o *observe.Observation) { o.File = `src\Ciphers.java` }), "backslash"},
		{"absolute path", mut(func(o *observe.Observation) { o.File = "/etc/passwd" }), "absolute"},
		{"drive path", mut(func(o *observe.Observation) { o.File = "C:/x/y.java" }), "absolute"},
		{"dotdot path", mut(func(o *observe.Observation) { o.File = "../x.java" }), "clean"},
		{"unclean path", mut(func(o *observe.Observation) { o.File = "a//b.java" }), "clean"},
		{"line zero", mut(func(o *observe.Observation) { o.Line = 0 }), "1-based"},
		{"negative col", mut(func(o *observe.Observation) { o.Col = -1 }), "column"},
		{"col zero is unknown and allowed", mut(func(o *observe.Observation) { o.Col = 0 }), ""},
		{"call without symbol", mut(func(o *observe.Observation) { o.Symbol = "" }), "empty symbol"},
		{"invalid utf8 raw", mut(func(o *observe.Observation) { o.Raw = "a\xffb" }), "UTF-8"},
		{"literal needs no symbol", observe.Observation{Kind: observe.KindLiteral, Lang: "c", File: "a.c", Line: 1, Value: "ML-KEM-768"}, ""},
		{"empty string literal is fine", observe.Observation{Kind: observe.KindLiteral, Lang: "c", File: "a.c", Line: 1}, ""},
		{"literal with args", observe.Observation{Kind: observe.KindLiteral, Lang: "c", File: "a.c", Line: 1, Args: []observe.Arg{{Kind: observe.ArgUnknown}}}, "only call and pem"},
		{"import without symbol", observe.Observation{Kind: observe.KindImport, Lang: "java", File: "A.java", Line: 3}, "empty symbol"},
		{"dependency", observe.Observation{Kind: observe.KindDependency, Lang: "manifest", File: "go.mod", Line: 5, Symbol: "golang.org/x/crypto", Value: "v0.30.0"}, ""},
		{"pem with decoded facts", observe.Observation{Kind: observe.KindPEM, Lang: "pem", File: "k.pem", Line: 1, Symbol: "RSA PRIVATE KEY",
			Args: []observe.Arg{{Kind: observe.ArgLiteral, Name: "bits", Value: "1024", LitType: observe.LitNumber}}}, ""},
		{"literal arg without type", mut(func(o *observe.Observation) {
			o.Args = []observe.Arg{{Kind: observe.ArgLiteral, Value: "x"}}
		}), "lit_type"},
		{"identifier arg with lit_type", mut(func(o *observe.Observation) {
			o.Args = []observe.Arg{{Kind: observe.ArgIdentifier, Value: "MODE", LitType: observe.LitString}}
		}), "lit_type"},
		{"bad arg kind", mut(func(o *observe.Observation) { o.Args = []observe.Arg{{Kind: "magic"}} }), "arg kind"},
		{"resolved identifier with provenance", mut(func(o *observe.Observation) {
			o.Args = []observe.Arg{{Kind: observe.ArgIdentifier, Value: "MODE", Resolved: "CBC", Provenance: "const MODE at Ciphers.java:9"}}
		}), ""},
		{"provenance without resolved", mut(func(o *observe.Observation) {
			o.Args = []observe.Arg{{Kind: observe.ArgIdentifier, Value: "MODE", Provenance: "const MODE"}}
		}), "provenance"},
		{"literal with resolved", mut(func(o *observe.Observation) {
			o.Args = []observe.Arg{{Kind: observe.ArgLiteral, Value: "1", LitType: observe.LitNumber, Resolved: "1"}}
		}), "resolved"},
		{"unknown arg resolved", mut(func(o *observe.Observation) {
			o.Args = []observe.Arg{{Kind: observe.ArgUnknown, Value: "???", Resolved: "x", Provenance: "p"}}
		}), "unknown arg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.o.Validate()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("Validate() = %v, want nil", err)
			case tt.wantErr != "" && err == nil:
				t.Fatalf("Validate() = nil, want error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("Validate() = %q, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestObserveSortIsCanonicalAndStable(t *testing.T) {
	t.Parallel()
	mk := func(file string, line, col int, k observe.Kind, sym string) observe.Observation {
		return observe.Observation{Kind: k, Lang: "c", File: file, Line: line, Col: col, Symbol: sym}
	}
	in := []observe.Observation{
		mk("b.c", 1, 1, observe.KindCall, "z"),
		mk("a.c", 9, 1, observe.KindCall, "z"),
		mk("a.c", 2, 5, observe.KindImport, "m"),
		mk("a.c", 2, 5, observe.KindCall, "y"),
		mk("a.c", 2, 5, observe.KindCall, "x"),
		mk("a.c", 2, 1, observe.KindPEM, "p"),
	}
	want := []string{"a.c:2:1:pem:p", "a.c:2:5:call:x", "a.c:2:5:call:y", "a.c:2:5:import:m", "a.c:9:1:call:z", "b.c:1:1:call:z"}
	for round := 0; round < 3; round++ {
		got := append([]observe.Observation(nil), in...)
		// rotate the input so the result cannot depend on the starting order
		got = append(got[round:], got[:round]...)
		observe.Sort(got)
		var names []string
		for _, o := range got {
			names = append(names, strings.Join([]string{o.File, observeItoa(o.Line), observeItoa(o.Col), string(o.Kind), o.Symbol}, ":"))
		}
		if !reflect.DeepEqual(names, want) {
			t.Fatalf("round %d: order = %v, want %v", round, names, want)
		}
	}
	if observe.Less(in[0], in[0]) {
		t.Error("Less must be irreflexive")
	}
}

func observeItoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestObserveJSONRoundTrip(t *testing.T) {
	t.Parallel()
	o := observeGoodCall()
	o.Args = append(o.Args,
		observe.Arg{Kind: observe.ArgIdentifier, Value: "MODE", Resolved: "CBC", Provenance: "const MODE at Ciphers.java:9"},
		observe.Arg{Kind: observe.ArgExpression, Value: `"AES/" + MODE`},
		observe.Arg{Kind: observe.ArgLiteral, Name: "bits", Value: "1024", LitType: observe.LitNumber},
		observe.Arg{Kind: observe.ArgUnknown, Value: "#define?"},
	)
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var back observe.Observation
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(o, back) {
		t.Fatalf("round trip changed the observation:\n got %+v\nwant %+v", back, o)
	}
	for _, key := range []string{`"kind":"call"`, `"lang":"java"`, `"lit_type":"string"`, `"resolved":"CBC"`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("JSON %s lacks %s", b, key)
		}
	}
	// zero-value optional fields must not appear in the output
	min := observe.Observation{Kind: observe.KindLiteral, Lang: "c", File: "a.c", Line: 1, Value: "x"}
	mb, _ := json.Marshal(min)
	if string(mb) != `{"kind":"literal","lang":"c","file":"a.c","line":1,"value":"x"}` {
		t.Errorf("minimal JSON = %s", mb)
	}
}

func TestObserveClipRaw(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("é", 300) // 2 bytes per rune: a naive byte cut would split a rune
	tests := []struct {
		name, in string
		check    func(t *testing.T, got string)
	}{
		{"collapses whitespace", "  a \n\t b   c ", func(t *testing.T, got string) {
			if got != "a b c" {
				t.Errorf("got %q", got)
			}
		}},
		{"short unchanged", `Cipher.getInstance("AES")`, func(t *testing.T, got string) {
			if got != `Cipher.getInstance("AES")` {
				t.Errorf("got %q", got)
			}
		}},
		{"cut on rune boundary", long, func(t *testing.T, got string) {
			if !utf8.ValidString(got) || !strings.HasSuffix(got, "...") || len(got) > observe.MaxRaw+3 {
				t.Errorf("got len %d valid=%v", len(got), utf8.ValidString(got))
			}
		}},
		{"invalid utf8 repaired", "a\xff\xfeb", func(t *testing.T, got string) {
			if !utf8.ValidString(got) {
				t.Errorf("got invalid UTF-8 %q", got)
			}
		}},
		{"empty", "", func(t *testing.T, got string) {
			if got != "" {
				t.Errorf("got %q", got)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.check(t, observe.ClipRaw(tt.in))
		})
	}
}

func TestObserveSanitize(t *testing.T) {
	t.Parallel()
	if got := observe.Sanitize("plain"); got != "plain" {
		t.Errorf("valid input changed: %q", got)
	}
	got := observe.Sanitize("a\x80b")
	if !utf8.ValidString(got) || !strings.Contains(got, "\uFFFD") {
		t.Errorf("Sanitize(%q) = %q", "a\x80b", got)
	}
}
