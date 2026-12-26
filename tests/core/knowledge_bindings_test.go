package core_test

import (
	"strings"
	"testing"
	"testing/fstest"

	"encrypinv/internal/core/knowledge"
)

const knBinding = `{"id":"java-cipher","language":"java","library":"javax.crypto","symbol":"Cipher.getInstance","role":"encrypt",
 "entity_from":{"arg":0,"parse":"transformation"},
 "params":[{"arg":1,"as":"key-bits"}],
 "tests":{"positive":[{"code":"Cipher.getInstance(\"AES/GCM/NoPadding\")","expect":"AES-GCM"}],"negative":[{"code":"cipher.getInstance2(x)","expect":"none"}]},
 "sources":[` + knSrc + `],"review_by":"2027-01-01"}`

func knBindFS(bindings ...string) fstest.MapFS {
	fsys := knFS(knEnt("AES-GCM", "composite-cipher", ""), "")
	fsys["bindings/java.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,"bindings":[` + strings.Join(bindings, ",") + `]}`)}
	return fsys
}

func TestBindingsLoadAndLookup(t *testing.T) {
	fixed := strings.NewReplacer(`"id":"java-cipher"`, `"id":"java-gcm"`, `"symbol":"Cipher.getInstance"`, `"symbol":"GCMParameterSpec"`,
		`"entity_from":{"arg":0,"parse":"transformation"}`, `"entity":"AES-GCM"`).Replace(knBinding)
	kb, err := knowledge.Load(knBindFS(knBinding, fixed))
	if err != nil {
		t.Fatal(err)
	}
	if got := kb.Bindings(); len(got) != 2 || got[0].ID != "java-cipher" {
		t.Fatalf("bindings = %+v", got)
	}
	if got := kb.BindingsFor("java", "", "Cipher.getInstance"); len(got) != 1 || got[0].EntityFrom == nil || got[0].EntityFrom.Parse != "transformation" {
		t.Errorf("lookup = %+v", got)
	}
	// Symbol matches exactly: a longer or shorter symbol is another symbol.
	for _, sym := range []string{"Cipher", "Cipher.getInstance2", "getInstance", "cipher.getinstance"} {
		if got := kb.BindingsFor("java", "", sym); len(got) != 0 {
			t.Errorf("symbol %q must not match: %+v", sym, got)
		}
	}
	if got := kb.BindingsFor("python", "", "Cipher.getInstance"); len(got) != 0 {
		t.Error("language must match")
	}
	if got := kb.BindingsFor("java", "other.lib", "Cipher.getInstance"); len(got) != 0 {
		t.Error("library must match when given")
	}
}

func TestBindingsValidation(t *testing.T) {
	r := func(old, new string) string { return strings.Replace(knBinding, old, new, 1) }
	bad := map[string]string{
		"unknown language":  r(`"language":"java"`, `"language":"cobol"`),
		"unknown role":      r(`"role":"encrypt"`, `"role":"cook"`),
		"no library":        r(`"library":"javax.crypto"`, `"library":""`),
		"neither entity":    r(`"entity_from":{"arg":0,"parse":"transformation"},`, ``),
		"both entity":       r(`"entity_from"`, `"entity":"AES-GCM","entity_from"`),
		"unknown entity":    r(`"entity_from":{"arg":0,"parse":"transformation"}`, `"entity":"Nope"`),
		"bad parse":         r(`"parse":"transformation"`, `"parse":"vibes"`),
		"negative arg":      r(`"arg":0`, `"arg":-1`),
		"bad param kind":    r(`"as":"key-bits"`, `"as":"mood"`),
		"no positive":       r(`"positive":[{"code":"Cipher.getInstance(\"AES/GCM/NoPadding\")","expect":"AES-GCM"}]`, `"positive":[]`),
		"no negative":       r(`"negative":[{"code":"cipher.getInstance2(x)","expect":"none"}]`, `"negative":[]`),
		"positive unknown":  r(`"expect":"AES-GCM"`, `"expect":"Nope"`),
		"negative not none": r(`"expect":"none"`, `"expect":"AES-GCM"`),
		"empty code":        r(`"code":"cipher.getInstance2(x)"`, `"code":""`),
		"no source":         r(`"sources":[`+knSrc+`]`, `"sources":[]`),
		"no review":         r(`"review_by":"2027-01-01"`, `"review_by":"x"`),
		"unknown field":     r(`"role":"encrypt"`, `"role":"encrypt","surprise":1`),
		"no id":             r(`"id":"java-cipher"`, `"id":""`),
	}
	for name, b := range bad {
		if _, err := knowledge.Load(knBindFS(b)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := knowledge.Load(knBindFS(knBinding, knBinding)); err == nil {
		t.Error("duplicate id (and duplicate symbol) must be rejected")
	}
	other := strings.Replace(knBinding, `"id":"java-cipher"`, `"id":"java-cipher-2"`, 1)
	if _, err := knowledge.Load(knBindFS(knBinding, other)); err == nil {
		t.Error("same language, library and symbol must be rejected")
	}
	if _, err := knowledge.Load(knBindFS(knBinding)); err != nil {
		t.Fatalf("good binding: %v", err)
	}
}

func TestSignalsValidation(t *testing.T) {
	sig := `{"id":"s1","title":"t","description":"d","kind":"plaintext-transport","candidate":true,"languages":["go"],"sources":[` + knSrc + `],"review_by":"2027-01-01"}`
	mk := func(s string) fstest.MapFS {
		fsys := knFS(knEnt("A", "hash", ""), "")
		fsys["signals.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,"signals":[` + s + `]}`)}
		return fsys
	}
	if kb, err := knowledge.Load(mk("")); err != nil || len(kb.Signals()) != 0 {
		t.Fatalf("empty signals file must be valid: %v", err)
	}
	if kb, err := knowledge.Load(mk(sig)); err != nil || len(kb.Signals()) != 1 {
		t.Fatalf("good signal: %v", err)
	}
	r := func(old, new string) string { return strings.Replace(sig, old, new, 1) }
	bad := map[string]string{
		"not a candidate": r(`"candidate":true`, `"candidate":false`),
		"unknown kind":    r(`"plaintext-transport"`, `"vibes"`),
		"unknown lang":    r(`"go"`, `"cobol"`),
		"no title":        r(`"title":"t"`, `"title":""`),
		"no source":       r(`"sources":[`+knSrc+`]`, `"sources":[]`),
		"bad review":      r(`2027-01-01`, `never`),
		"duplicate":       sig + "," + sig,
	}
	for name, s := range bad {
		if _, err := knowledge.Load(mk(s)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// The shipped signals file is empty until the missing-crypto stage fills it.
func TestShippedSignalsAndBindingsLoad(t *testing.T) {
	kb := knLoad(t)
	_ = kb.Signals()
	_ = kb.Bindings()
}

// Additive binding fields (stage 06): keyword names, params_only, default_mode.
func knBindFSWith(bindings ...string) fstest.MapFS {
	fsys := knFS(knEnt("AES-GCM", "composite-cipher", "")+","+knEnt("ECB", "mode", "")+","+knEnt("AES", "block-cipher", ""), "")
	fsys["bindings/java.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,"bindings":[` + strings.Join(bindings, ",") + `]}`)}
	return fsys
}

func TestBindingsKeywordParamsOnlyDefaultMode(t *testing.T) {
	r := func(old, new string) string { return strings.Replace(knBinding, old, new, 1) }
	good := map[string]string{
		"keyword name on a param":     r(`{"arg":1,"as":"key-bits"}`, `{"arg":1,"name":"key_size","as":"key-bits"}`),
		"keyword-only param":          r(`{"arg":1,"as":"key-bits"}`, `{"arg":-1,"name":"key_size","as":"key-bits"}`),
		"keyword name on entity_from": r(`"entity_from":{"arg":0,"parse":"transformation"}`, `"entity_from":{"arg":-1,"name":"algorithm","parse":"transformation"}`),
		"default mode":                r(`"role":"encrypt",`, `"role":"encrypt","default_mode":"ECB",`),
		"params only":                 r(`"entity_from":{"arg":0,"parse":"transformation"},`, `"params_only":true,`),
		"params only, keyword":        r(`"entity_from":{"arg":0,"parse":"transformation"},`, `"params_only":true,`),
	}
	for name, b := range good {
		kb, err := knowledge.Load(knBindFSWith(b))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := kb.Bindings()[0]
		switch name {
		case "keyword name on a param", "keyword-only param":
			if got.Params[0].Name != "key_size" {
				t.Errorf("%s: %+v", name, got.Params)
			}
		case "default mode":
			if got.DefaultMode != "ECB" {
				t.Errorf("%s: %+v", name, got)
			}
		case "params only":
			if !got.ParamsOnly || got.Entity != "" || got.EntityFrom != nil {
				t.Errorf("%s: %+v", name, got)
			}
		}
	}
	bad := map[string]string{
		"negative arg without name":      r(`{"arg":1,"as":"key-bits"}`, `{"arg":-1,"as":"key-bits"}`),
		"params only with entity":        r(`"entity_from":{"arg":0,"parse":"transformation"},`, `"params_only":true,"entity":"AES-GCM",`),
		"params only with entity_from":   r(`"entity_from"`, `"params_only":true,"entity_from"`),
		"params only without params":     r(`"entity_from":{"arg":0,"parse":"transformation"},`, `"params_only":true,`) + "",
		"default mode unknown":           r(`"role":"encrypt",`, `"role":"encrypt","default_mode":"Nope",`),
		"default mode not a mode":        r(`"role":"encrypt",`, `"role":"encrypt","default_mode":"AES",`),
		"default mode without transform": strings.Replace(strings.Replace(knBinding, `"entity_from":{"arg":0,"parse":"transformation"}`, `"entity":"AES-GCM"`, 1), `"role":"encrypt",`, `"role":"encrypt","default_mode":"ECB",`, 1),
	}
	bad["params only without params"] = strings.Replace(bad["params only without params"], `"params":[{"arg":1,"as":"key-bits"}],`, ``, 1)
	for name, b := range bad {
		if _, err := knowledge.Load(knBindFSWith(b)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestBindingsEntityCandidates(t *testing.T) {
	cand := func(extra string) string {
		return strings.Replace(strings.Replace(knBinding, `"entity_from":{"arg":0,"parse":"transformation"}`, `"entity_candidates":["AES","ECB"]`+extra, 1), `"role":"encrypt",`, `"role":"encrypt",`, 1)
	}
	kb, err := knowledge.Load(knBindFSWith(cand("")))
	if err != nil || len(kb.Bindings()[0].EntityCandidates) != 2 {
		t.Fatalf("%v", err)
	}
	for name, b := range map[string]string{
		"one candidate":     strings.Replace(cand(""), `["AES","ECB"]`, `["AES"]`, 1),
		"unknown candidate": strings.Replace(cand(""), `["AES","ECB"]`, `["AES","Nope"]`, 1),
		"duplicate":         strings.Replace(cand(""), `["AES","ECB"]`, `["AES","AES"]`, 1),
		"with entity":       cand(`,"entity":"AES"`),
		"with params only":  cand(`,"params_only":true`),
	} {
		if _, err := knowledge.Load(knBindFSWith(b)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
