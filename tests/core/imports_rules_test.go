package core_test

import (
	"strings"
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

// The resolver facts, pinned as they were when they were `lang ==` branches in
// resolve/consts.go.
func TestLangResolveFacts(t *testing.T) {
	t.Parallel()
	for _, id := range langpkg.IDs() {
		r, im := langpkg.ResolveFacts(id), langpkg.ImportFacts(id)
		group := map[string][]string{"c": {"c", "cpp"}, "cpp": {"c", "cpp"}, "javascript": {"javascript", "typescript"}, "typescript": {"javascript", "typescript"}}[id]
		if len(r.ConstGroup) != len(group) || (len(group) == 2 && (r.ConstGroup[0] != group[0] || r.ConstGroup[1] != group[1])) {
			t.Errorf("%s: ConstGroup = %v, want %v", id, r.ConstGroup, group)
		}
		link := map[string]langpkg.LinkMode{"javascript": langpkg.LinkRelativeModule, "typescript": langpkg.LinkRelativeModule, "c": langpkg.LinkQuotedInclude, "cpp": langpkg.LinkQuotedInclude,
			"ruby": langpkg.LinkRequireRelative, "php": langpkg.LinkRequire, "rust": langpkg.LinkModDecl}[id]
		if r.Link != link {
			t.Errorf("%s: Link = %v, want %v", id, r.Link, link)
		}
		if want := id == "c" || id == "cpp" || id == "ruby" || id == "php"; r.WholeFile != want {
			t.Errorf("%s: WholeFile = %v", id, r.WholeFile)
		}
		if (id == "python") != r.Reexports || (id == "python") != im.RelativeDots {
			t.Errorf("%s: Reexports/RelativeDots = %v/%v", id, r.Reexports, im.RelativeDots)
		}
		if (id == "go") != r.QualByDir {
			t.Errorf("%s: QualByDir = %v", id, r.QualByDir)
		}
		scope := map[string]langpkg.ScopeMode{"go": langpkg.ScopeSameDirBare, "java": langpkg.ScopeSameDirType, "csharp": langpkg.ScopeTypeQualified}[id]
		if r.Scope != scope {
			t.Errorf("%s: Scope = %v, want %v", id, r.Scope, scope)
		}
		if want := map[bool]string{true: "::"}[id == "rust"]; im.PathSep != want {
			t.Errorf("%s: PathSep = %q", id, im.PathSep)
		}
	}
}

// The facts about matching, following and recording, pinned as they were when
// they were `lang ==` branches in resolve/repo.go, flow.go, wrappers.go and
// summary.go.
func TestLangResolveFactsMatching(t *testing.T) {
	t.Parallel()
	type want struct {
		def       langpkg.DefMode
		module    langpkg.ModulePathMode
		receivers []string
		bare      langpkg.BareMode
		selfPref  string
	}
	wants := map[string]want{
		"python":     {langpkg.DefQualified, langpkg.ModulePathFileDotted, []string{"self", "cls"}, langpkg.BareFunctionInFile, ""},
		"java":       {langpkg.DefQualified, langpkg.ModulePathDirDotted, []string{"this"}, langpkg.BareClassMember, ""},
		"go":         {langpkg.DefPackageDir, 0, nil, 0, ""},
		"javascript": {langpkg.DefRelativeModule, 0, nil, 0, ""},
		"typescript": {langpkg.DefRelativeModule, 0, nil, 0, ""},
		"c":          {langpkg.DefFileOrUnique, 0, nil, 0, ""},
		"cpp":        {langpkg.DefFileOrUnique, 0, nil, 0, ""},
		"csharp":     {langpkg.DefSameFile, langpkg.ModulePathTypeOnly, nil, 0, ""},
		"rust":       {langpkg.DefSameFile, 0, nil, 0, ""},
		"php":        {langpkg.DefSameFile, 0, nil, 0, ""},
		"ruby":       {langpkg.DefSameFile, 0, nil, 0, "self."},
	}
	flow := map[string]bool{"java": true, "python": true, "go": true, "javascript": true, "typescript": true, "c": true, "cpp": true, "csharp": true, "rust": true, "php": true, "ruby": true}
	for _, id := range langpkg.IDs() {
		r, w := langpkg.ResolveFacts(id), wants[id]
		if r.Def != w.def || r.ModulePath != w.module || r.Bare != w.bare || r.SelfPrefix != w.selfPref || strings.Join(r.SelfReceivers, ",") != strings.Join(w.receivers, ",") {
			t.Errorf("%s: matching facts = %+v, want %+v", id, r, w)
		}
		if r.FlowSupported != flow[id] || r.Overloads != (id == "java") || r.ClassFieldFlow != (id == "java") ||
			r.ModuleLevelFlow != (id == "python") || r.SelfParam != (id == "python") || r.KeepUnreadableConsts != (id == "python") {
			t.Errorf("%s: flow facts = %+v", id, r)
		}
		if (id == "javascript" || id == "typescript") != (strings.Join(r.ModuleExts, ",") == ".js,.ts,.mjs,.cjs,.jsx,.tsx") {
			t.Errorf("%s: ModuleExts = %v", id, r.ModuleExts)
		}
	}
}
