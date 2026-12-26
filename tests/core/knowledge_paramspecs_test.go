package core_test

import (
	"reflect"
	"testing"
	"testing/fstest"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
)

// The parameter specifications used to be written into scan/match.go as
// strings.HasSuffix checks on ".PBEKeySpec", ".PBEParameterSpec" and
// ".ECGenParameterSpec", with the entities EC (never an entity id), ECC, ECDSA, ECDH (curve) and the
// role kdf (iterations) as targets. This pins the data to those old checks.
func TestParamSpecsFrozen(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatalf("knowledge.Load: %v", err)
	}
	type row struct {
		Suffix, Fills, Role string
		Entities            []string
	}
	got := map[string]row{}
	for _, s := range kb.ParamSpecs() {
		got[s.SymbolSuffix] = row{s.SymbolSuffix, s.Fills, s.IntoRole, s.IntoEntities}
	}
	want := map[string]row{
		".ECGenParameterSpec": {".ECGenParameterSpec", "curve", "", []string{"ECC", "ECDSA", "ECDH"}},
		".PBEKeySpec":         {".PBEKeySpec", "iterations", "kdf", nil},
		".PBEParameterSpec":   {".PBEParameterSpec", "iterations", "kdf", nil},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("param specs changed:\n got %+v\nwant %+v", got, want)
	}
	ec := kb.ParamSpecs()[0]
	for _, s := range kb.ParamSpecs() {
		if s.SymbolSuffix == ".ECGenParameterSpec" {
			ec = s
		}
	}
	if !ec.Accepts("ECDH", "key-agreement") || ec.Accepts("RSA", "kdf") {
		t.Fatalf("ECGenParameterSpec targets are wrong")
	}
}

func TestParamSpecsValidation(t *testing.T) {
	t.Parallel()
	entity := `{"schema_version": 1, "entities": [{"id": "aes", "type": "block-cipher",
 "sources": [{"title": "FIPS 197", "url": "https://csrc.nist.gov/pubs/fips/197/final", "accessed": "2026-12-15"}],
 "review_by": "2027-06-30"}]}`
	src := `"sources": [{"title": "x", "url": "https://example.org/x", "accessed": "2026-12-15"}], "review_by": "2027-06-30"`
	cases := map[string]string{
		"no_dot":         `{"id": "a", "symbol_suffix": "PBEKeySpec", "fills": "iterations", "into_role": "kdf", ` + src + `}`,
		"bad_fills":      `{"id": "a", "symbol_suffix": ".X", "fills": "salt", "into_role": "kdf", ` + src + `}`,
		"no_target":      `{"id": "a", "symbol_suffix": ".X", "fills": "curve", ` + src + `}`,
		"two_targets":    `{"id": "a", "symbol_suffix": ".X", "fills": "curve", "into_role": "kdf", "into_entities": ["aes"], ` + src + `}`,
		"unknown_role":   `{"id": "a", "symbol_suffix": ".X", "fills": "curve", "into_role": "nope", ` + src + `}`,
		"unknown_entity": `{"id": "a", "symbol_suffix": ".X", "fills": "curve", "into_entities": ["nope"], ` + src + `}`,
		"no_source":      `{"id": "a", "symbol_suffix": ".X", "fills": "curve", "into_role": "kdf", "sources": [], "review_by": "2027-06-30"}`,
		"bad_date":       `{"id": "a", "symbol_suffix": ".X", "fills": "curve", "into_role": "kdf", "sources": [{"title": "x", "url": "https://example.org/x", "accessed": "2026-12-15"}], "review_by": "soon"}`,
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fsys := fstest.MapFS{
				"entities/aes.json": &fstest.MapFile{Data: []byte(entity)},
				"paramspecs.json":   &fstest.MapFile{Data: []byte(`{"schema_version": 1, "param_specs": [` + spec + `]}`)},
			}
			if _, err := knowledge.Load(fsys); err == nil {
				t.Fatalf("expected an error for %s", name)
			}
		})
	}
}
