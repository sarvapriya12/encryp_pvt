package rules_test

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/walk"
)

var updateHardcoding = flag.Bool("update-hardcoding", false, "rewrite hardcoding_allow.tsv from current counts")

const (
	ruleLangBranch = "lang-branch"
	ruleCryptoName = "crypto-name"
	ruleMagicLimit = "magic-limit"
)

var extraLangIDs = []string{
	"c", "cpp", "csharp", "go", "java", "javascript", "typescript", "python",
	"ruby", "php", "rust", "kotlin", "scala", "groovy", "lua", "swift",
	"dart", "config", "manifest", "pem", "component", "html", "hcl",
	"batch", "shell",
}

var limitNameRe = regexp.MustCompile(`(?i)max|min|limit|budget|depth|window|cap|timeout|workers`)

type siteKey struct {
	Path string
	Rule string
}

type allowEntry struct {
	Path   string
	Rule   string
	Count  int
	Reason string
}

type funcStat struct {
	Name  string
	Path  string
	Line  int
	Lines int
}

type scanReport struct {
	Counts map[siteKey]int
	Funcs  []funcStat
}

func buildLangIDSet() map[string]bool {
	m := make(map[string]bool, len(extraLangIDs)+32)
	for _, id := range walk.SourceLanguages() {
		m[id] = true
	}
	for _, id := range extraLangIDs {
		m[id] = true
	}
	return m
}

func buildCryptoMatcher(kb *knowledge.KB) (resolve func(string) bool, prefixes []string) {
	seen := make(map[string]bool)
	for _, b := range kb.Bindings() {
		if b.Library != "" && !seen[b.Library] {
			seen[b.Library] = true
			prefixes = append(prefixes, b.Library)
		}
	}
	for _, ns := range kb.Namespaces() {
		if ns.Prefix != "" && !seen[ns.Prefix] {
			seen[ns.Prefix] = true
			prefixes = append(prefixes, ns.Prefix)
		}
	}
	sort.Strings(prefixes)
	return func(s string) bool {
		_, ok := kb.Resolve(s)
		return ok
	}, prefixes
}

func countHardCoding(root string, kb *knowledge.KB) (*scanReport, error) {
	langIDs := buildLangIDSet()
	kbResolves, cryptoPrefixes := buildCryptoMatcher(kb)

	rep := &scanReport{
		Counts: make(map[siteKey]int),
	}

	internalDir := filepath.Join(root, "internal")
	fset := token.NewFileSet()

	err := filepath.WalkDir(internalDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		name := d.Name()
		if d.IsDir() {
			if p != internalDir && (name == "testdata" || name == "vendor" || name == "node_modules" ||
				strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}

		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)

		f, perr := parser.ParseFile(fset, p, nil, 0)
		if perr != nil {
			return fmt.Errorf("cannot parse %s: %w", rel, perr)
		}

		skipLangBranch := strings.HasPrefix(rel, "internal/core/lang/")
		skipCryptoName := strings.HasPrefix(rel, "internal/core/knowledge/") ||
			strings.HasPrefix(rel, "internal/datasync/") ||
			strings.HasPrefix(rel, "internal/feedback/") ||
			strings.HasPrefix(rel, "internal/core/verify/") ||
			strings.HasPrefix(rel, "internal/utils/")
		base := filepath.Base(rel)
		skipMagicLimit := base == "limits.go" || base == "options.go"

		skipTags := make(map[*ast.BasicLit]bool)

		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				return false
			}

			switch node := n.(type) {
			case *ast.ImportSpec:
				return false

			case *ast.Field:
				if node.Tag != nil {
					skipTags[node.Tag] = true
				}

			case *ast.FuncDecl:
				if node.Body != nil {
					start := fset.Position(node.Pos()).Line
					end := fset.Position(node.End()).Line
					rep.Funcs = append(rep.Funcs, funcStat{
						Name:  formatFuncName(node),
						Path:  rel,
						Line:  start,
						Lines: end - start + 1,
					})
				}

			case *ast.BinaryExpr:
				if !skipLangBranch && (node.Op == token.EQL || node.Op == token.NEQ) {
					if isLangLiteral(node.X, langIDs) && isLangVarExpr(node.Y) {
						rep.Counts[siteKey{rel, ruleLangBranch}]++
					} else if isLangLiteral(node.Y, langIDs) && isLangVarExpr(node.X) {
						rep.Counts[siteKey{rel, ruleLangBranch}]++
					}
				}
				if !skipMagicLimit {
					if node.Op == token.LSS || node.Op == token.LEQ || node.Op == token.GTR || node.Op == token.GEQ {
						if isIntLitAtLeast(node.X, 16) {
							rep.Counts[siteKey{rel, ruleMagicLimit}]++
						}
						if isIntLitAtLeast(node.Y, 16) {
							rep.Counts[siteKey{rel, ruleMagicLimit}]++
						}
					} else if node.Op == token.MUL {
						if (isAnyIntLit(node.X) && isTimeUnitExpr(node.Y)) ||
							(isAnyIntLit(node.Y) && isTimeUnitExpr(node.X)) {
							rep.Counts[siteKey{rel, ruleMagicLimit}]++
						}
					}
				}

			case *ast.SwitchStmt:
				if !skipLangBranch && node.Tag != nil && exprContainsLang(node.Tag) && node.Body != nil {
					for _, stmt := range node.Body.List {
						cc, ok := stmt.(*ast.CaseClause)
						if !ok {
							continue
						}
						for _, expr := range cc.List {
							if isLangLiteral(expr, langIDs) {
								rep.Counts[siteKey{rel, ruleLangBranch}]++
							}
						}
					}
				}

			case *ast.CompositeLit:
				if !skipLangBranch {
					for _, elt := range node.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if ok && isLangLiteral(kv.Key, langIDs) {
							rep.Counts[siteKey{rel, ruleLangBranch}]++
						}
					}
				}

			case *ast.ValueSpec:
				if !skipMagicLimit {
					for i, id := range node.Names {
						if i < len(node.Values) && limitNameRe.MatchString(id.Name) && isAnyIntLit(node.Values[i]) {
							rep.Counts[siteKey{rel, ruleMagicLimit}]++
						}
					}
				}

			case *ast.BasicLit:
				if !skipCryptoName && node.Kind == token.STRING && !skipTags[node] {
					if s, uerr := strconv.Unquote(node.Value); uerr == nil && len(s) >= 2 {
						if isCryptoLiteral(s, kbResolves, cryptoPrefixes) {
							rep.Counts[siteKey{rel, ruleCryptoName}]++
						}
					}
				}
			}

			return true
		})

		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(rep.Funcs, func(i, j int) bool {
		if rep.Funcs[i].Lines != rep.Funcs[j].Lines {
			return rep.Funcs[i].Lines > rep.Funcs[j].Lines
		}
		if rep.Funcs[i].Path != rep.Funcs[j].Path {
			return rep.Funcs[i].Path < rep.Funcs[j].Path
		}
		return rep.Funcs[i].Line < rep.Funcs[j].Line
	})

	return rep, nil
}

func formatFuncName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	var recv string
	switch t := fn.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			recv = "(*" + id.Name + ")"
		}
	case *ast.Ident:
		recv = "(" + t.Name + ")"
	}
	if recv == "" {
		return fn.Name.Name
	}
	return recv + "." + fn.Name.Name
}

func isLangLiteral(e ast.Expr, langIDs map[string]bool) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return false
	}
	return langIDs[s]
}

func isLangVarExpr(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.Ident:
		return strings.Contains(strings.ToLower(v.Name), "lang")
	case *ast.SelectorExpr:
		return strings.Contains(strings.ToLower(v.Sel.Name), "lang")
	default:
		return false
	}
}

func exprContainsLang(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		if id, ok := n.(*ast.Ident); ok {
			if strings.Contains(strings.ToLower(id.Name), "lang") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isAnyIntLit(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.INT
}

func isIntLitAtLeast(e ast.Expr, min int64) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return false
	}
	v, err := strconv.ParseInt(lit.Value, 0, 64)
	return err == nil && v >= min
}

func isTimeUnitExpr(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Name != "time" {
		return false
	}
	switch sel.Sel.Name {
	case "Second", "Millisecond", "Minute":
		return true
	default:
		return false
	}
}

func isCryptoLiteral(s string, kbResolves func(string) bool, prefixes []string) bool {
	if kbResolves(s) {
		return true
	}
	for _, p := range prefixes {
		if s == p || strings.HasPrefix(s, p+".") || strings.HasPrefix(s, p+"/") {
			return true
		}
	}
	return false
}

func loadAllowList(path string) ([]allowEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []allowEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 4 {
			return nil, fmt.Errorf("%s:%d: expected 4 tab-separated fields, got %d", path, lineNo, len(parts))
		}
		cnt, err := strconv.Atoi(parts[2])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: invalid count %q: %w", path, lineNo, parts[2], err)
		}
		entries = append(entries, allowEntry{
			Path:   parts[0],
			Rule:   parts[1],
			Count:  cnt,
			Reason: parts[3],
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func writeAllowList(path string, counts map[siteKey]int) error {
	var keys []siteKey
	for k, c := range counts {
		if c > 0 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Path != keys[j].Path {
			return keys[i].Path < keys[j].Path
		}
		return keys[i].Rule < keys[j].Rule
	})

	var buf bytes.Buffer
	for _, k := range keys {
		fmt.Fprintf(&buf, "%s\t%s\t%d\tseed\n", k.Path, k.Rule, counts[k])
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func compareCounts(actual map[siteKey]int, allow []allowEntry) []string {
	allowMap := make(map[siteKey]allowEntry, len(allow))
	for _, e := range allow {
		allowMap[siteKey{e.Path, e.Rule}] = e
	}

	var errs []string
	for k, cnt := range actual {
		if cnt <= 0 {
			continue
		}
		e, ok := allowMap[k]
		if !ok {
			errs = append(errs, fmt.Sprintf("%s [%s]: found %d site(s), not in allow-list", k.Path, k.Rule, cnt))
			continue
		}
		if cnt > e.Count {
			errs = append(errs, fmt.Sprintf("%s [%s]: found %d site(s), above allow-list %d", k.Path, k.Rule, cnt, e.Count))
		} else if cnt < e.Count {
			errs = append(errs, fmt.Sprintf("%s [%s]: found %d site(s), below allow-list %d (stale: lower the allow-list count)", k.Path, k.Rule, cnt, e.Count))
		}
	}

	for _, e := range allow {
		k := siteKey{e.Path, e.Rule}
		if actual[k] == 0 && e.Count > 0 {
			errs = append(errs, fmt.Sprintf("%s [%s]: found 0 site(s), below allow-list %d (stale: lower the allow-list count)", k.Path, k.Rule, e.Count))
		}
	}

	sort.Strings(errs)
	return errs
}

func loadEmbeddedKB(t *testing.T) *knowledge.KB {
	t.Helper()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatalf("knowledge.Load: %v", err)
	}
	return kb
}

func TestHardCoding(t *testing.T) {
	root := moduleRoot(t)
	kb := loadEmbeddedKB(t)

	rep, err := countHardCoding(root, kb)
	if err != nil {
		t.Fatal(err)
	}

	totals := map[string]int{
		ruleLangBranch: 0,
		ruleCryptoName: 0,
		ruleMagicLimit: 0,
	}
	for k, c := range rep.Counts {
		totals[k.Rule] += c
	}
	t.Logf("per-rule totals: %s=%d %s=%d %s=%d",
		ruleLangBranch, totals[ruleLangBranch],
		ruleCryptoName, totals[ruleCryptoName],
		ruleMagicLimit, totals[ruleMagicLimit])

	over100 := 0
	for _, fn := range rep.Funcs {
		if fn.Lines > 100 {
			over100++
		}
	}
	t.Logf("functions over 100 lines: %d", over100)
	limit := 10
	if len(rep.Funcs) < limit {
		limit = len(rep.Funcs)
	}
	for i := 0; i < limit; i++ {
		fn := rep.Funcs[i]
		t.Logf("  top %d: %s (%s:%d) %d lines", i+1, fn.Name, fn.Path, fn.Line, fn.Lines)
	}

	allowPath := filepath.Join(root, "tests", "rules", "testdata", "hardcoding_allow.tsv")
	if *updateHardcoding {
		if err := writeAllowList(allowPath, rep.Counts); err != nil {
			t.Fatal(err)
		}
		t.Logf("updated %s", allowPath)
		return
	}

	allow, err := loadAllowList(allowPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range compareCounts(rep.Counts, allow) {
		t.Error(msg)
	}
}

func TestHardCodingDetectsNewSite(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/sample/sample.go", `package sample

func check(lang string) string {
	if lang == "python" {
		return "hashlib.sha256"
	}
	return ""
}
`)
	kb := loadEmbeddedKB(t)
	rep, err := countHardCoding(root, kb)
	if err != nil {
		t.Fatal(err)
	}
	if got := rep.Counts[siteKey{"internal/sample/sample.go", ruleLangBranch}]; got != 1 {
		t.Errorf("lang-branch count = %d, want 1", got)
	}
	if got := rep.Counts[siteKey{"internal/sample/sample.go", ruleCryptoName}]; got != 1 {
		t.Errorf("crypto-name count = %d, want 1", got)
	}
}

func TestHardCodingCompareCounts(t *testing.T) {
	actual := map[siteKey]int{
		{"internal/a.go", ruleLangBranch}: 3,
		{"internal/b.go", ruleCryptoName}: 2,
	}

	t.Run("exact match", func(t *testing.T) {
		allow := []allowEntry{
			{Path: "internal/a.go", Rule: ruleLangBranch, Count: 3, Reason: "r"},
			{Path: "internal/b.go", Rule: ruleCryptoName, Count: 2, Reason: "r"},
		}
		if errs := compareCounts(actual, allow); len(errs) != 0 {
			t.Fatalf("expected no errors, got %v", errs)
		}
	})

	t.Run("missing entry", func(t *testing.T) {
		allow := []allowEntry{
			{Path: "internal/a.go", Rule: ruleLangBranch, Count: 3, Reason: "r"},
		}
		errs := compareCounts(actual, allow)
		if len(errs) != 1 || !strings.Contains(errs[0], "not in allow-list") {
			t.Fatalf("expected missing entry error, got %v", errs)
		}
	})

	t.Run("lower allow-list count", func(t *testing.T) {
		allow := []allowEntry{
			{Path: "internal/a.go", Rule: ruleLangBranch, Count: 2, Reason: "r"},
			{Path: "internal/b.go", Rule: ruleCryptoName, Count: 2, Reason: "r"},
		}
		errs := compareCounts(actual, allow)
		if len(errs) != 1 || !strings.Contains(errs[0], "above allow-list") {
			t.Fatalf("expected above allow-list error, got %v", errs)
		}
	})

	t.Run("higher allow-list count", func(t *testing.T) {
		allow := []allowEntry{
			{Path: "internal/a.go", Rule: ruleLangBranch, Count: 4, Reason: "r"},
			{Path: "internal/b.go", Rule: ruleCryptoName, Count: 2, Reason: "r"},
			{Path: "internal/c.go", Rule: ruleMagicLimit, Count: 1, Reason: "r"},
		}
		errs := compareCounts(actual, allow)
		if len(errs) != 2 || !strings.Contains(errs[0], "below allow-list") || !strings.Contains(errs[1], "below allow-list") {
			t.Fatalf("expected two below allow-list errors, got %v", errs)
		}
	})
}
