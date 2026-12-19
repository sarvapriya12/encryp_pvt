package rules_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "encrypinv/"

// layer is one dependency rule of the engine: the packages under dir must not
// import the listed packages (a trailing "/" means everything below), except
// the listed exceptions, which each carry the reason.
type layer struct {
	dir        string
	forbidden  []string
	exceptions map[string]string // import -> reason
}

var layerRules = []layer{
	{dir: "internal/core/lang", forbidden: []string{"internal/"}},
	{dir: "internal/core/lines", forbidden: []string{"internal/"}},
	{dir: "internal/core/lexmask", forbidden: []string{"internal/core/readers/", "internal/core/scan", "internal/core/walk"}},
	{dir: "internal/core/imports", forbidden: []string{"internal/core/resolve", "internal/core/scan", "internal/core/signals", "internal/core/readers/"}},
	{dir: "internal/core/observe", forbidden: []string{"internal/"}},
	{dir: "internal/core/trace", forbidden: []string{"internal/core/readers/", "internal/core/walk", "internal/core/scan"}},
	{dir: "internal/core/finding", forbidden: []string{"internal/core/readers/", "internal/core/walk", "internal/core/scan"}},
	{dir: "internal/core/knowledge", forbidden: []string{"internal/core/readers/", "internal/core/walk", "internal/core/scan"}},
	{dir: "internal/core/walk", forbidden: []string{"internal/core/readers/", "internal/core/scan", "internal/core/resolve"}},
	{dir: "internal/core/resolve", forbidden: []string{"internal/core/scan", "internal/core/signals", "internal/core/readers/"}},
	{dir: "internal/core/signals", forbidden: []string{"internal/core/scan", "internal/core/readers/"}},
	{dir: "internal/core/constructs", forbidden: []string{"internal/core/scan", "internal/core/readers/"}},
	{dir: "internal/core/scan", forbidden: []string{"internal/commands", "internal/core/readers/"},
		exceptions: map[string]string{"internal/core/readers/registry": "the one place that names the concrete readers"}},
	{dir: "internal/core", forbidden: []string{"internal/commands"}},
}

// A reader may use only the data model, the language table, the line helpers,
// the shared C-family code and, where one reader is built on another, that
// reader (component on ts, config on shell).
var readerAllowed = []string{
	"internal/core/observe", "internal/core/lang", "internal/core/lines", "internal/core/lexmask", "internal/core/readerdata",
	"internal/core/imports", "internal/core/readers/cfamily", "internal/core/trace", "internal/utils",
}

var readerDelegation = map[string][]string{
	"component": {"internal/core/readers/ts"},
	"config":    {"internal/core/readers/shell"},
}

func matchesImport(imp, rule string) bool {
	if strings.HasSuffix(rule, "/") {
		return strings.HasPrefix(imp, rule)
	}
	return imp == rule || strings.HasPrefix(imp, rule+"/")
}

// productionImports returns, for every non-test package directory below dir,
// the internal imports of its files (module prefix removed).
func productionImports(t *testing.T, root, dir string) map[string]map[string]bool {
	t.Helper()
	out := map[string]map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, filepath.Dir(p))
		pkg := filepath.ToSlash(rel)
		for _, im := range f.Imports {
			path, _ := strconv.Unquote(im.Path.Value)
			if !strings.HasPrefix(path, modulePath) {
				continue
			}
			if out[pkg] == nil {
				out[pkg] = map[string]bool{}
			}
			out[pkg][strings.TrimPrefix(path, modulePath)] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestLayers(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, rule := range layerRules {
		for pkg, imports := range productionImports(t, root, rule.dir) {
			for _, imp := range sortedKeys(imports) {
				if _, ok := rule.exceptions[imp]; ok {
					continue
				}
				for _, bad := range rule.forbidden {
					if matchesImport(imp, bad) {
						t.Errorf("%s imports %s: the layer rule for %s forbids %s", pkg, imp, rule.dir, bad)
					}
				}
			}
		}
	}
}

func TestReadersImportOnlyTheSharedLayer(t *testing.T) {
	root := filepath.Join("..", "..")
	const base = "internal/core/readers/"
	for pkg, imports := range productionImports(t, root, "internal/core/readers") {
		name := strings.TrimPrefix(pkg, base)
		if name == "registry" || name == "cfamily" {
			continue
		}
		allowed := append(append([]string{}, readerAllowed...), readerDelegation[name]...)
		for _, imp := range sortedKeys(imports) {
			if imp == pkg || strings.HasPrefix(imp, pkg+"/") {
				continue
			}
			ok := false
			for _, a := range allowed {
				if matchesImport(imp, a) {
					ok = true
					break
				}
			}
			if !ok {
				t.Errorf("reader %s imports %s: readers may import only %v (plus %v)", name, imp, readerAllowed, readerDelegation[name])
			}
		}
	}
}
