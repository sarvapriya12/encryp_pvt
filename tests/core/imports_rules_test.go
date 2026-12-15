package core_test

import (
	"testing"

	"encrypinv/internal/core/imports"
	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
)

// Each consumer reads an import slightly differently; the rule table keeps
// those differences. The expected values were produced by the three functions
// this package replaced (resolve.importLocal, scan.importLocalName,
// signals.importLocal) before they were merged.
func TestImportsLocalNameRules(t *testing.T) {
	t.Parallel()
	resolveGo := imports.Rules{Separators: "/.:", Stars: []string{".*", "::*"}, Major: imports.MajorAtoi}
	resolveRust := imports.Rules{Separators: "/.:", Stars: []string{".*", "::*"}, DeclValue: "mod"}
	scanAny := imports.Rules{Separators: "/.", Stars: []string{".*"}, Major: imports.MajorAtoi}
	signalsAny := imports.Rules{Separators: "/.", Stars: []string{".*"}, Major: imports.MajorDigits}
	cases := []struct {
		name string
		r    imports.Rules
		imp  observe.Observation
		want string
	}{
		{"alias wins", resolveGo, observe.Observation{Symbol: "a/b/c", Value: "x"}, "x"},
		{"blank alias ignored", resolveGo, observe.Observation{Symbol: "a/b/c", Value: "_"}, "c"},
		{"dot alias ignored", resolveGo, observe.Observation{Symbol: "a/b/c", Value: "."}, "c"},
		{"empty path", resolveGo, observe.Observation{}, ""},
		{"go major version dropped", resolveGo, observe.Observation{Symbol: "github.com/x/lib/v2"}, "lib"},
		{"go major needs a slash", resolveGo, observe.Observation{Symbol: "lib.v2"}, "v2"},
		{"go v1 is a version too", resolveGo, observe.Observation{Symbol: "x/lib/v1"}, "lib"},
		{"go lone v2 stays", resolveGo, observe.Observation{Symbol: "v2"}, "v2"},
		{"resolve: java wildcard", resolveGo, observe.Observation{Symbol: "java.util.*"}, "util"},
		{"resolve: rust wildcard", resolveRust, observe.Observation{Symbol: "a::b::*"}, "b"},
		{"resolve: rust path splits at ::", resolveRust, observe.Observation{Symbol: "ring::digest"}, "digest"},
		{"resolve: rust mod binds nothing", resolveRust, observe.Observation{Symbol: "consts", Value: "mod"}, ""},
		{"resolve: other language keeps v2 (major off)", imports.Rules{Separators: "/.:", Stars: []string{".*", "::*"}}, observe.Observation{Symbol: "x/lib/v2"}, "v2"},
		{"scan: rust path stays whole", scanAny, observe.Observation{Symbol: "ring::digest"}, "ring::digest"},
		{"scan: version dropped in any language", scanAny, observe.Observation{Symbol: "x/lib/v3"}, "lib"},
		{"scan: Atoi accepts v+1", scanAny, observe.Observation{Symbol: "x/lib/v+1"}, "lib"},
		{"signals: digits only, v+1 stays", signalsAny, observe.Observation{Symbol: "x/lib/v+1"}, "v+1"},
		{"signals: version dropped", signalsAny, observe.Observation{Symbol: "x/lib/v3"}, "lib"},
		{"signals: wildcard", signalsAny, observe.Observation{Symbol: "java.security.*"}, "security"},
	}
	for _, c := range cases {
		if got := imports.LocalName(c.imp, c.r); got != c.want {
			t.Errorf("%s: LocalName(%+v) = %q, want %q", c.name, c.imp, got, c.want)
		}
	}
}

// The language facts the scan and resolve stages read, pinned as they were
// when they were written as `lang ==` branches.
func TestLangImportFacts(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"python", "go"} {
		if !langpkg.ImportFacts(id).Gated {
			t.Errorf("%s must be import-gated", id)
		}
	}
	for _, id := range langpkg.IDs() {
		f := langpkg.ImportFacts(id)
		if (id == "python" || id == "go") != f.Gated {
			t.Errorf("%s: Gated = %v", id, f.Gated)
		}
		if (id == "go") != f.MajorSuffix {
			t.Errorf("%s: MajorSuffix = %v", id, f.MajorSuffix)
		}
		if (id == "rust") != (f.DeclValue == "mod") || (id != "rust" && f.DeclValue != "") {
			t.Errorf("%s: DeclValue = %q", id, f.DeclValue)
		}
		if (id == "csharp") != f.UsingOpensNamespace {
			t.Errorf("%s: UsingOpensNamespace = %v", id, f.UsingOpensNamespace)
		}
		if want := id == "javascript" || id == "typescript"; want != (f.ModulePrefix == "node:") || (!want && f.ModulePrefix != "") {
			t.Errorf("%s: ModulePrefix = %q", id, f.ModulePrefix)
		}
		if want := id == "java"; want != (len(f.Implicit) == 1 && f.Implicit[0] == "java.lang") || (!want && len(f.Implicit) != 0) {
			t.Errorf("%s: Implicit = %v", id, f.Implicit)
		}
	}
}
