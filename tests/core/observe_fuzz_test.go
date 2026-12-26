package core_test

import (
	"testing"
	"unicode/utf8"

	"encrypinv/internal/core/observe"
)

func FuzzObserveClipRaw(f *testing.F) {
	for _, s := range []string{"", "a b", "\xff", "é", `Cipher.getInstance("AES")`, "\n\n\t"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := observe.ClipRaw(s)
		if !utf8.ValidString(got) {
			t.Fatalf("ClipRaw(%q) = %q is not valid UTF-8", s, got)
		}
		if len(got) > observe.MaxRaw+len("...") {
			t.Fatalf("ClipRaw(%q) has %d bytes", s, len(got))
		}
	})
}

func FuzzObserveValidateNeverPanics(f *testing.F) {
	f.Add("call", "java", "a/b.java", 3, 1, "sym", "val", "raw", "literal", "string")
	f.Add("", "", "", -1, -1, "", "", "\xff", "", "")
	f.Fuzz(func(t *testing.T, kind, lang, file string, line, col int, sym, val, raw, argKind, litType string) {
		o := observe.Observation{
			Kind: observe.Kind(kind), Lang: lang, File: file, Line: line, Col: col, Symbol: sym, Value: val, Raw: raw,
			Args: []observe.Arg{{Kind: observe.ArgKind(argKind), Value: val, LitType: observe.LitType(litType)}},
		}
		_ = o.Validate() // must return, never panic
		_ = observe.Less(o, o)
	})
}
