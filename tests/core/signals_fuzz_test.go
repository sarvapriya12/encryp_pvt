package core_test

import (
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/signals"
)

// FuzzSignalsMatch feeds arbitrary strings through every kind of observation:
// the engine must never panic and every finding must stay valid.
func FuzzSignalsMatch(f *testing.F) {
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		f.Fatal(err)
	}
	e, err := signals.New(kb)
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{"http://a.b/c", "http://[::1", "ftp://u:p@h:99999/x?y", "\xff\xfe", "http://%s", "ssl.CERT_NONE", "TLSv1 TLSv1.1", "(a, b) -> true", "listen [::]:80;", "", "ldap://"} {
		f.Add(s, s, s)
	}
	f.Fuzz(func(t *testing.T, sym, val, raw string) {
		var obs []observe.Observation
		for _, lang := range []string{"go", "python", "java", "config", "javascript", "c", "csharp", "rust"} {
			for _, k := range []observe.Kind{observe.KindCall, observe.KindConfigKey, observe.KindLiteral, observe.KindConstant, observe.KindImport} {
				o := observe.Observation{Kind: k, Lang: lang, File: "f", Line: 1, Symbol: sym, Value: val, Raw: raw, Function: sym}
				if k == observe.KindCall {
					o.Args = []observe.Arg{
						{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: val, Name: sym},
						{Kind: observe.ArgIdentifier, Value: sym},
						{Kind: observe.ArgExpression, Value: raw, Name: "verify"},
					}
				}
				obs = append(obs, o)
			}
		}
		for _, h := range e.MatchFileHits(obs, "", nil) {
			if p := h.Finding.Validate(); len(p) != 0 && h.Finding.File != "" {
				t.Fatalf("invalid finding: %v", p)
			}
		}
	})
}
