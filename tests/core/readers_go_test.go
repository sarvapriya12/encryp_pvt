package core_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"encrypinv/internal/core/observe"
	golang "encrypinv/internal/core/readers/golang"
	"encrypinv/internal/core/walk"
)

// goreaderRead reads src as a Go file through the checking wrapper, which
// validates every observation and the canonical order.
func goreaderRead(t testing.TB, name, src string) []observe.Observation {
	t.Helper()
	obs, err := observe.Checked(golang.New()).Read(context.Background(), observe.File{Path: name, Lang: "go", Content: []byte(src)})
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return obs
}

// goreaderFind returns the observations of kind k with the given symbol.
func goreaderFind(obs []observe.Observation, k observe.Kind, symbol string) []observe.Observation {
	var out []observe.Observation
	for _, o := range obs {
		if o.Kind == k && o.Symbol == symbol {
			out = append(out, o)
		}
	}
	return out
}

// goreaderOne returns the single observation of kind k and symbol, failing otherwise.
func goreaderOne(t *testing.T, obs []observe.Observation, k observe.Kind, symbol string) observe.Observation {
	t.Helper()
	got := goreaderFind(obs, k, symbol)
	if len(got) != 1 {
		t.Fatalf("want exactly one %s %q, got %d in:\n%s", k, symbol, len(got), goreaderDump(obs))
	}
	return got[0]
}

func goreaderDump(obs []observe.Observation) string {
	var b strings.Builder
	for _, o := range obs {
		fmt.Fprintf(&b, "%d:%d %s %q val=%q fn=%q", o.Line, o.Col, o.Kind, o.Symbol, o.Value, o.Function)
		for _, a := range o.Args {
			fmt.Fprintf(&b, " [%s", a.Kind)
			if a.Name != "" {
				fmt.Fprintf(&b, " %s=", a.Name)
			}
			fmt.Fprintf(&b, " %q", a.Value)
			if a.Resolved != "" {
				fmt.Fprintf(&b, " => %q (%s)", a.Resolved, a.Provenance)
			}
			b.WriteString("]")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// ---- corpus ---------------------------------------------------------------

func goreaderCorpusDir(t testing.TB) string {
	t.Helper()
	dir := os.Getenv("ENCRYP_TEST_REPOS")
	if dir == "" {
		dir = os.Getenv("ENCRYP_CORPUS")
	}
	if dir == "" {
		dir = filepath.Join("..", "..", "_workspace", "test_repos")
	}
	dir = filepath.Join(dir, "go")
	if st, err := os.Stat(filepath.Join(dir, "ground_truth.jsonl")); err != nil || st.IsDir() {
		t.Skipf("Go corpus not found at %s (set ENCRYP_TEST_REPOS)", dir)
	}
	return dir
}

type goreaderTruth struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function"`
	Match    string `json:"-"`
}

func goreaderLoadTruth(t testing.TB, dir string) []goreaderTruth {
	t.Helper()
	var cases []struct {
		ID    string `json:"id"`
		Match string `json:"match"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	match := map[string]string{}
	for _, c := range cases {
		match[c.ID] = c.Match
	}
	f, err := os.Open(filepath.Join(dir, "ground_truth.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []goreaderTruth
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var g goreaderTruth
		if err := json.Unmarshal(sc.Bytes(), &g); err != nil {
			t.Fatal(err)
		}
		g.Match = match[g.ID]
		out = append(out, g)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func goreaderCorpusRead(t testing.TB, dir, rel string) (obs []observe.Observation, content []byte) {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	obs, err = observe.Checked(golang.New()).Read(context.Background(), observe.File{Path: rel, Lang: "go", Content: content})
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return obs, content
}

var goreaderAssignLHS = regexp.MustCompile(`^[\w, ]+(:=|=)\s*`)

// goreaderParseMatch turns the text a case matches into an expression the
// test can pick apart. It is independent of the reader under test: it only
// uses go/parser on the matched text.
//
//	call       "md5.Sum(d)", "rsa.EncryptOAEP(" (partial: closed with parens)
//	field      "InsecureSkipVerify: true" (parsed inside T{...})
//	name       "tls.VersionTLS10"
func goreaderParseMatch(match string) (kind string, e ast.Expr, text string, partial bool, ok bool) {
	m := strings.TrimSpace(match)
	m = strings.TrimPrefix(m, "return ")
	m = goreaderAssignLHS.ReplaceAllString(m, "")
	if x, err := parser.ParseExpr(m); err == nil {
		if _, isCall := x.(*ast.CallExpr); isCall {
			return "call", x, m, false, true
		}
		return "name", x, m, false, true
	}
	for n := 1; n <= 3; n++ {
		closed := m + strings.Repeat(")", n)
		if x, err := parser.ParseExpr(closed); err == nil {
			if _, isCall := x.(*ast.CallExpr); isCall {
				return "call", x, closed, true, true
			}
		}
	}
	if x, err := parser.ParseExpr("T{" + m + "}"); err == nil {
		return "field", x, m, false, true
	}
	return "", nil, "", false, false
}

func goreaderNorm(s string) string { return strings.Join(strings.Fields(s), " ") }

// goreaderImports maps the local name of every import observation to its path.
func goreaderImports(obs []observe.Observation) map[string]string {
	m := map[string]string{}
	for _, o := range obs {
		if o.Kind != observe.KindImport {
			continue
		}
		name := o.Value
		if name == "" {
			name = path.Base(o.Symbol)
		}
		m[name] = o.Symbol
	}
	return m
}

// goreaderWantSymbol computes the symbol a call to fun should carry: the
// import path replaces the local package name.
func goreaderWantSymbol(fun ast.Expr, imports map[string]string, src string) string {
	if sel, ok := fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok {
			if p, ok := imports[id.Name]; ok {
				return p + "." + sel.Sel.Name
			}
		}
	}
	return goreaderNorm(src[fun.Pos()-1 : fun.End()-1])
}

// goreaderWantArg checks one parsed argument of the matched text against the
// reader's argument.
func goreaderWantArg(t *testing.T, id string, i int, want ast.Expr, src string, got observe.Arg) {
	t.Helper()
	text := goreaderNorm(src[want.Pos()-1 : want.End()-1])
	switch x := want.(type) {
	case *ast.BasicLit:
		if got.Kind != observe.ArgLiteral {
			t.Errorf("%s arg %d: kind %s, want literal", id, i, got.Kind)
			return
		}
		if x.Kind == token.STRING {
			u, _ := strconv.Unquote(x.Value)
			if got.LitType != observe.LitString || got.Value != u {
				t.Errorf("%s arg %d: got %s %q, want string %q", id, i, got.LitType, got.Value, u)
			}
		} else if got.LitType != observe.LitNumber || got.Value != x.Value {
			t.Errorf("%s arg %d: got %s %q, want number %s", id, i, got.LitType, got.Value, x.Value)
		}
	default:
		if got.Value != text {
			t.Errorf("%s arg %d: value %q, want %q", id, i, got.Value, text)
		}
	}
}

// TestGoreaderCorpusTruePositives checks that every TP case of the Go corpus
// has an observation at the labelled line with the symbol and arguments
// written in the matched text.
func TestGoreaderCorpusTruePositives(t *testing.T) {
	dir := goreaderCorpusDir(t)
	truth := goreaderLoadTruth(t, dir)
	covered, total := 0, 0
	for _, g := range truth {
		if g.Label != "TP" {
			continue
		}
		total++
		g := g
		ok := t.Run(g.ID, func(t *testing.T) {
			obs, _ := goreaderCorpusRead(t, dir, g.File)
			imports := goreaderImports(obs)
			kind, e, m, partial, parsed := goreaderParseMatch(g.Match)
			if !parsed {
				t.Fatalf("cannot parse matched text %q", g.Match)
			}
			var onLine []observe.Observation
			for _, o := range obs {
				if o.Line == g.Line {
					onLine = append(onLine, o)
				}
			}
			dump := goreaderDump(onLine)
			switch kind {
			case "call":
				call := e.(*ast.CallExpr)
				want := goreaderWantSymbol(call.Fun, imports, m)
				var hit *observe.Observation
				for i := range onLine {
					if onLine[i].Kind == observe.KindCall && onLine[i].Symbol == want {
						hit = &onLine[i]
						break
					}
				}
				if hit == nil {
					t.Fatalf("no call %q on line %d; observations there:\n%s", want, g.Line, dump)
				}
				if g.Function != "" && hit.Function != g.Function {
					t.Errorf("function %q, want %q", hit.Function, g.Function)
				}
				if !partial && len(hit.Args) != len(call.Args) {
					t.Fatalf("%d args, want %d:\n%s", len(hit.Args), len(call.Args), dump)
				}
				for i, a := range call.Args {
					if i >= len(hit.Args) {
						t.Fatalf("missing arg %d:\n%s", i, dump)
					}
					goreaderWantArg(t, g.ID, i, a, m, hit.Args[i])
				}
			case "name":
				text := goreaderNorm(g.Match)
				text = goreaderNorm(strings.TrimPrefix(text, "return "))
				found := false
				for _, o := range onLine {
					for _, a := range o.Args {
						if a.Value == text {
							found = true
						}
					}
				}
				if !found {
					t.Fatalf("no argument %q on line %d:\n%s", text, g.Line, dump)
				}
			case "field":
				kv := e.(*ast.CompositeLit).Elts[0].(*ast.KeyValueExpr)
				key := kv.Key.(*ast.Ident).Name
				val := goreaderNorm(g.Match[strings.Index(g.Match, ":")+1:])
				var ck, comp bool
				for _, o := range onLine {
					if o.Kind == observe.KindConfigKey && strings.HasSuffix(o.Symbol, "."+key) && o.Value == val {
						ck = true
						if g.Function != "" && o.Function != g.Function {
							t.Errorf("function %q, want %q", o.Function, g.Function)
						}
					}
				}
				for _, o := range obs {
					if o.Kind != observe.KindCall || o.Line > g.Line {
						continue
					}
					for _, a := range o.Args {
						if a.Name == key && a.Value == val {
							comp = true
						}
					}
				}
				if !ck {
					t.Errorf("no config-key *.%s = %q on line %d:\n%s", key, val, g.Line, dump)
				}
				if !comp {
					t.Errorf("no composite literal call with argument %s=%q:\n%s", key, val, goreaderDump(obs))
				}
			}
		})
		if ok {
			covered++
		}
	}
	t.Logf("Go corpus true positives covered: %d of %d", covered, total)
	if total == 0 {
		t.Fatal("no TP cases found")
	}
}

// goreaderComments returns the [start, end) byte ranges of every comment.
func goreaderComments(content []byte) [][2]int {
	fset := token.NewFileSet()
	file := fset.AddFile("x.go", -1, len(content))
	var s scanner.Scanner
	s.Init(file, content, func(token.Position, string) {}, scanner.ScanComments)
	var out [][2]int
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			return out
		}
		if tok == token.COMMENT {
			off := file.Offset(pos)
			out = append(out, [2]int{off, off + len(lit)})
		}
	}
}

// TestGoreaderCorpusTrueNegatives: text of a TN case that sits in a comment
// produces nothing; text in code produces no call and no string literal.
func TestGoreaderCorpusTrueNegatives(t *testing.T) {
	dir := goreaderCorpusDir(t)
	truth := goreaderLoadTruth(t, dir)
	total := 0
	for _, g := range truth {
		if g.Label != "TN" {
			continue
		}
		total++
		g := g
		t.Run(g.ID, func(t *testing.T) {
			obs, content := goreaderCorpusRead(t, dir, g.File)
			li := walk.NewLineIndex(content)
			lineText := string(li.Text(g.Line))
			col := strings.Index(lineText, g.Match)
			if col < 0 {
				t.Fatalf("matched text %q is not on line %d: %q", g.Match, g.Line, lineText)
			}
			off := li.Start(g.Line) + col
			inComment := false
			for _, c := range goreaderComments(content) {
				if off >= c[0] && off < c[1] {
					inComment = true
				}
			}
			for _, o := range obs {
				if o.Line != g.Line {
					continue
				}
				if inComment && o.Col >= col+1 {
					t.Errorf("observation from comment text: %+v", o)
				}
				if !inComment && (o.Kind == observe.KindCall || o.Kind == observe.KindLiteral) {
					t.Errorf("call or literal on a TN code line: %+v", o)
				}
			}
			// nothing anywhere carries the prose of the TN case
			for _, o := range obs {
				for _, s := range []string{o.Symbol, o.Value, o.Raw} {
					if inComment && s != "" && strings.Contains(g.Match, s) && len(s) > 3 && o.Line == g.Line {
						t.Errorf("observation repeats comment text %q: %+v", s, o)
					}
				}
			}
		})
	}
	t.Logf("Go corpus true negatives checked: %d", total)
	if total == 0 {
		t.Fatal("no TN cases found")
	}
}

// TestGoreaderCorpusNothingFromComments: over every Go file of the corpus, no
// observation starts inside a comment.
func TestGoreaderCorpusNothingFromComments(t *testing.T) {
	dir := goreaderCorpusDir(t)
	files := 0
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		obs, content := goreaderCorpusRead(t, dir, filepath.ToSlash(rel))
		files++
		goreaderAssertNoneInComments(t, obs, content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no Go files")
	}
}

func goreaderAssertNoneInComments(t testing.TB, obs []observe.Observation, content []byte) {
	t.Helper()
	li := walk.NewLineIndex(content)
	comments := goreaderComments(content)
	sort.Slice(comments, func(i, j int) bool { return comments[i][0] < comments[j][0] })
	for _, o := range obs {
		start := li.Start(o.Line)
		if start < 0 || o.Col < 1 {
			continue
		}
		off := start + o.Col - 1
		for _, c := range comments {
			if off >= c[0] && off < c[1] {
				t.Errorf("observation inside a comment at %d:%d: %+v", o.Line, o.Col, o)
			}
		}
	}
}

// ---- behaviour on small sources -------------------------------------------

func TestGoreaderImportsAndAliases(t *testing.T) {
	t.Parallel()
	src := `package p

import (
	"crypto/sha1"
	m "crypto/md5"
	. "crypto/sha256"
	_ "crypto/rc4"
	"math/rand/v2"
	"gopkg.in/yaml.v3"
	"github.com/mattn/go-sqlite3"
)

func f(d []byte) {
	_ = m.Sum(d)
	_ = sha1.Sum(d)
	_ = Sum256(d)
	_ = rand.IntN(5)
	yaml.Marshal(d)
	sqlite3.Open()
}
`
	obs := goreaderRead(t, "a.go", src)
	imports := map[string]string{}
	for _, o := range obs {
		if o.Kind == observe.KindImport {
			imports[o.Symbol] = o.Value
		}
	}
	for path, alias := range map[string]string{"crypto/md5": "m", "crypto/sha256": ".", "crypto/rc4": "_", "crypto/sha1": ""} {
		if got, ok := imports[path]; !ok || got != alias {
			t.Errorf("import %s alias = %q (present %v), want %q", path, got, ok, alias)
		}
	}
	for _, sym := range []string{"crypto/md5.Sum", "crypto/sha1.Sum", "math/rand/v2.IntN", "gopkg.in/yaml.v3.Marshal", "github.com/mattn/go-sqlite3.Open"} {
		goreaderOne(t, obs, observe.KindCall, sym)
	}
	// a dot-imported name cannot be told from one declared in another file
	goreaderOne(t, obs, observe.KindCall, "Sum256")
}

func TestGoreaderShadowedImportKeepsLocalName(t *testing.T) {
	t.Parallel()
	obs := goreaderRead(t, "a.go", `package p

import "crypto/md5"

func f(md5 hasher) {
	md5.Sum(nil)
}

func g() {
	md5.Sum(nil)
}
`)
	if got := goreaderFind(obs, observe.KindCall, "md5.Sum"); len(got) != 1 || got[0].Function != "f" {
		t.Errorf("shadowed call: %s", goreaderDump(obs))
	}
	if got := goreaderFind(obs, observe.KindCall, "crypto/md5.Sum"); len(got) != 1 || got[0].Function != "g" {
		t.Errorf("imported call: %s", goreaderDump(obs))
	}
}

func TestGoreaderConstFolding(t *testing.T) {
	t.Parallel()
	src := `package p

import "crypto/cipher"

const Mode = "AES/" + "GCM"
const (
	Bits    = 1 << 11
	Half    = Bits / 2
	Prefix  = "x"
	Name    = Prefix + "-" + Mode
	A       = iota
	B
)

func f(b cipher.Block) {
	use(Mode, Bits, Half, Name, "a"+"b", B, 8*128, unknown, Prefix+other)
	const local = 3072
	use(local, -1, 0x10, 'c', true, nil)
}
`
	obs := goreaderRead(t, "k.go", src)
	calls := goreaderFind(obs, observe.KindCall, "use")
	if len(calls) != 2 {
		t.Fatalf("calls: %s", goreaderDump(obs))
	}
	type want struct {
		kind                  observe.ArgKind
		value, resolved, prov string
	}
	check := func(a observe.Arg, w want) {
		t.Helper()
		if a.Kind != w.kind || a.Value != w.value || a.Resolved != w.resolved {
			t.Errorf("arg = %+v, want %+v", a, w)
		}
		if w.prov != "" && !strings.Contains(a.Provenance, w.prov) {
			t.Errorf("arg %q provenance %q, want to contain %q", a.Value, a.Provenance, w.prov)
		}
		if w.resolved != "" && a.Provenance == "" {
			t.Errorf("arg %q resolved without provenance", a.Value)
		}
	}
	first := calls[0].Args
	check(first[0], want{observe.ArgIdentifier, "Mode", "AES/GCM", "const Mode at k.go:5"})
	check(first[1], want{observe.ArgIdentifier, "Bits", "2048", "const Bits at k.go:7"})
	check(first[2], want{observe.ArgIdentifier, "Half", "1024", "const Half at k.go:8"})
	check(first[3], want{observe.ArgIdentifier, "Name", "x-AES/GCM", "const Name at k.go:10"})
	check(first[4], want{observe.ArgExpression, `"a"+"b"`, "ab", "literals"})
	check(first[5], want{observe.ArgIdentifier, "B", "5", "const B at k.go:12"})
	check(first[6], want{observe.ArgExpression, "8*128", "1024", ""})
	check(first[7], want{observe.ArgIdentifier, "unknown", "", ""})
	check(first[8], want{observe.ArgExpression, "Prefix+other", "", ""})
	second := calls[1].Args
	check(second[0], want{observe.ArgIdentifier, "local", "3072", "const local at k.go:17"})
	check(second[1], want{observe.ArgLiteral, "-1", "", ""})
	if second[1].LitType != observe.LitNumber || second[3].LitType != observe.LitNumber || second[4].LitType != observe.LitBool || second[5].LitType != observe.LitNull {
		t.Errorf("literal types: %+v", second)
	}
	c := goreaderOne(t, obs, observe.KindConstant, "Name")
	if c.Value != "x-AES/GCM" || !strings.Contains(c.Raw, `Prefix + "-" + Mode`) {
		t.Errorf("constant Name = %+v", c)
	}
	if c := goreaderOne(t, obs, observe.KindConstant, "Mode"); c.Value != "AES/GCM" {
		t.Errorf("constant Mode = %+v", c)
	}
	if c := goreaderOne(t, obs, observe.KindConstant, "local"); c.Value != "3072" || c.Function != "f" {
		t.Errorf("constant local = %+v", c)
	}
	// the pieces of a folded constant are not reported as separate literals
	for _, o := range obs {
		if o.Kind == observe.KindLiteral {
			t.Errorf("unexpected literal observation %+v", o)
		}
	}
}

func TestGoreaderConstCycleAndHugeAreUnknown(t *testing.T) {
	t.Parallel()
	obs := goreaderRead(t, "c.go", `package p

const X = Y
const Y = X
const S0 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const S1 = S0 + S0 + S0 + S0
const S2 = S1 + S1 + S1 + S1
const S3 = S2 + S2 + S2 + S2
const S4 = S3 + S3
const Big = 1 << 100000
const Div = 1 / 0

func f() { use(X, S4, Big, Div) }
`)
	call := goreaderOne(t, obs, observe.KindCall, "use")
	for i, a := range call.Args {
		if a.Resolved != "" {
			t.Errorf("arg %d %q should be unresolved: %+v", i, a.Value, a)
		}
	}
}

func TestGoreaderCompositeLiteral(t *testing.T) {
	t.Parallel()
	src := `package p

import (
	"crypto/tls"
	alias "crypto/x509"
)

const min = tls.VersionTLS12

func cfg() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ServerName:         "a" + "b",
		RootCAs:            alias.NewCertPool(),
	}
}

var pools = []tls.Config{{MinVersion: 5}, {}}
var raw = []byte{1, 2}
var names = map[string]string{"alg": "x"}
`
	obs := goreaderRead(t, "t.go", src)
	var c observe.Observation
	for _, o := range goreaderFind(obs, observe.KindCall, "crypto/tls.Config") {
		if o.Line == 11 {
			c = o
		}
	}
	if c.Line != 11 || c.Function != "cfg" {
		t.Errorf("composite at %d in %q", c.Line, c.Function)
	}
	if len(c.Args) != 4 || c.Args[0].Name != "InsecureSkipVerify" || c.Args[0].LitType != observe.LitBool || c.Args[0].Value != "true" ||
		c.Args[1].Name != "MinVersion" || c.Args[1].Value != "tls.VersionTLS10" || c.Args[2].Resolved != "ab" {
		t.Errorf("args: %+v", c.Args)
	}
	var ck observe.Observation
	for _, o := range goreaderFind(obs, observe.KindConfigKey, "crypto/tls.Config.MinVersion") {
		if o.Line == 13 {
			ck = o
		}
	}
	if ck.Line != 13 || ck.Value != "tls.VersionTLS10" {
		t.Errorf("config-key = %+v", ck)
	}
	if ck := goreaderOne(t, obs, observe.KindConfigKey, "crypto/tls.Config.InsecureSkipVerify"); ck.Line != 12 || ck.Value != "true" {
		t.Errorf("config-key = %+v", ck)
	}
	// elided element types take the type of the enclosing slice
	if got := goreaderFind(obs, observe.KindCall, "crypto/tls.Config"); len(got) != 3 {
		t.Errorf("want 3 tls.Config literals (1 + 2 elided), got %d:\n%s", len(got), goreaderDump(obs))
	}
	// plain containers are not config structs, their strings are literals
	for _, o := range obs {
		if o.Kind == observe.KindCall && (strings.HasPrefix(o.Symbol, "[]") || strings.HasPrefix(o.Symbol, "map")) {
			t.Errorf("container literal reported as call: %+v", o)
		}
	}
	var lits []string
	for _, o := range obs {
		if o.Kind == observe.KindLiteral {
			lits = append(lits, o.Value)
		}
	}
	sort.Strings(lits)
	if strings.Join(lits, ",") != "alg,x" {
		t.Errorf("literals = %v", lits)
	}
}

func TestGoreaderFieldAssignment(t *testing.T) {
	t.Parallel()
	obs := goreaderRead(t, "t.go", `package p

import (
	"crypto/tls"
	"net/http"
)

func f() {
	var c tls.Config
	c.MinVersion = tls.VersionTLS10
	c.InsecureSkipVerify = true
	http.DefaultClient = nil
	x := 1
	x = 2
	var u localCfg
	u.MinVersion = 1
}
`)
	if ck := goreaderOne(t, obs, observe.KindConfigKey, "crypto/tls.Config.MinVersion"); ck.Value != "tls.VersionTLS10" || ck.Line != 10 || ck.Function != "f" {
		t.Errorf("crypto/tls.Config.MinVersion = %+v", ck)
	}
	goreaderOne(t, obs, observe.KindConfigKey, "crypto/tls.Config.InsecureSkipVerify")
	goreaderOne(t, obs, observe.KindConfigKey, "net/http.DefaultClient")
	goreaderOne(t, obs, observe.KindConfigKey, "u.MinVersion")
}

func TestGoreaderEnclosingFunction(t *testing.T) {
	t.Parallel()
	src := `package p

import "crypto/md5"

type T struct{}
type G[K any] struct{}

func top() { md5.New() }

func (t *T) ptr() { md5.New() }

func (t T) val() { md5.New() }

func (g *G[K]) gen() { md5.New() }

func lits() {
	func() { md5.New() }()
	go func() { md5.New() }()
}

var pkg = func() { md5.New() }

var pkgCall = md5.New()

func init() { md5.New() }
`
	obs := goreaderRead(t, "f.go", src)
	got := map[int]string{}
	for _, o := range goreaderFind(obs, observe.KindCall, "crypto/md5.New") {
		got[o.Line] = o.Function
	}
	want := map[int]string{8: "top", 10: "T.ptr", 12: "T.val", 14: "G.gen", 17: "lits", 18: "lits", 21: "pkg", 23: "", 25: "init"}
	for line, fn := range want {
		if g, ok := got[line]; !ok || g != fn {
			t.Errorf("line %d: function %q (present %v), want %q", line, g, ok, fn)
		}
	}
}

func TestGoreaderNothingFromCommentsOrTags(t *testing.T) {
	t.Parallel()
	src := "// md5.Sum(\"in line comment\")\n" +
		"package p\n\n" +
		"/* sha1.Sum(\"in block comment\")\n   const X = \"c\" */\n" +
		"import \"crypto/md5\" // rc4.NewCipher(\"trailing\")\n\n" +
		"type S struct {\n\tA string `json:\"des3\"`\n}\n\n" +
		"func f() {\n\t// aes.NewCipher(\"inside function\")\n\t_ = md5.Sum(nil) /* des.New(\"x\") */\n\ts := \"// not a comment\"\n\t_ = s + `/* nor this */`\n}\n"
	obs := goreaderRead(t, "c.go", src)
	goreaderAssertNoneInComments(t, obs, []byte(src))
	for _, o := range obs {
		for _, bad := range []string{"in line comment", "in block comment", "trailing", "inside function", "des3", `"c"`, "des.New"} {
			if strings.Contains(o.Value+o.Raw+o.Symbol, bad) {
				t.Errorf("observation carries commented text %q: %+v", bad, o)
			}
		}
	}
	// but strings that merely look like comments are real literals
	var lits []string
	for _, o := range obs {
		if o.Kind == observe.KindLiteral {
			lits = append(lits, o.Value)
		}
	}
	sort.Strings(lits)
	if strings.Join(lits, "|") != "/* nor this */|// not a comment" {
		t.Errorf("literals = %q", lits)
	}
	goreaderOne(t, obs, observe.KindCall, "crypto/md5.Sum")
}

func TestGoreaderLiteralObservations(t *testing.T) {
	t.Parallel()
	obs := goreaderRead(t, "l.go", `package p

var algo = "AES/ECB/PKCS5Padding"
var empty = ""
var n = 1024

func f(x string) bool {
	switch x {
	case "md5", "sha1":
		return true
	}
	use("arg")
	return x == "raw"
}
`)
	var lits []string
	for _, o := range obs {
		if o.Kind == observe.KindLiteral {
			lits = append(lits, o.Value)
			if o.Symbol != "" || len(o.Args) != 0 {
				t.Errorf("literal with symbol or args: %+v", o)
			}
		}
	}
	sort.Strings(lits)
	want := []string{"AES/ECB/PKCS5Padding", "md5", "raw", "sha1"}
	if strings.Join(lits, "|") != strings.Join(want, "|") {
		t.Errorf("literals = %q, want %q (call arguments and empty strings are not literal observations)", lits, want)
	}
}

func TestGoreaderCallShapes(t *testing.T) {
	t.Parallel()
	obs := goreaderRead(t, "s.go", `package p

import (
	"crypto/sha256"
	"fmt"
)

func f(d []byte) {
	sha256.New().Write(d)
	fmt.Println(sha256.Sum256(d)[:4], []byte("x"), map[string]int{"a": 1}, func() {})
	g[int](1)
	defer fmt.Println("bye")
}
`)
	for _, sym := range []string{"crypto/sha256.New", "crypto/sha256.New().Write", "fmt.Println", "crypto/sha256.Sum256", "g", "[]byte"} {
		if len(goreaderFind(obs, observe.KindCall, sym)) == 0 {
			t.Errorf("missing call %q in:\n%s", sym, goreaderDump(obs))
		}
	}
	pl := goreaderFind(obs, observe.KindCall, "fmt.Println")
	if len(pl) != 2 || len(pl[0].Args) != 4 {
		t.Fatalf("Println: %s", goreaderDump(obs))
	}
	if a := pl[0].Args[0]; a.Kind != observe.ArgExpression || a.Value != "sha256.Sum256(d)[:4]" {
		t.Errorf("slice arg: %+v", a)
	}
	if o := goreaderFind(obs, observe.KindCall, "crypto/sha256.New().Write")[0]; o.Raw != "sha256.New().Write(d)" || o.Col != 15 && o.Col != 2 {
		// the selector is reported at its own name when the chain starts with a call
		t.Errorf("chained call raw %q col %d", o.Raw, o.Col)
	}
}

func TestGoreaderTolerantInput(t *testing.T) {
	t.Parallel()
	good := "package p\n\nimport \"crypto/md5\"\n\nfunc f() { md5.Sum(nil) }\n"
	cases := map[string]string{
		"empty":            "",
		"bom":              "\xef\xbb\xbf" + good,
		"crlf":             strings.ReplaceAll(good, "\n", "\r\n"),
		"cr only":          strings.ReplaceAll(good, "\n", "\r"),
		"bom crlf":         "\xef\xbb\xbf" + strings.ReplaceAll(good, "\n", "\r\n"),
		"invalid utf8":     "package p\n\nfunc f() { use(\"a\xffb\", 1) }\n",
		"nul bytes":        "package p\x00\x00\nfunc f() {}\n\x00",
		"binary":           "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00",
		"no package":       "import \"crypto/md5\"\n\nfunc f() { md5.Sum(nil) }\n",
		"truncated":        good[:len(good)-12],
		"unterminated str": "package p\nfunc f() { use(\"abc\n}\n",
		"deep parens":      "package p\nvar x = " + strings.Repeat("(", 5000) + "1" + strings.Repeat(")", 5000) + "\n",
	}
	for name, src := range cases {
		src := src
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			obs := goreaderRead(t, "t.go", src) // Checked: valid UTF-8, order, positions
			switch name {
			case "bom", "crlf", "bom crlf", "truncated", "no package":
				c := goreaderFind(obs, observe.KindCall, "crypto/md5.Sum")
				want := 1
				if name == "truncated" {
					want = 0
				}
				if len(c) < want {
					t.Fatalf("md5.Sum not found:\n%s", goreaderDump(obs))
				}
				if name == "crlf" || name == "bom" || name == "bom crlf" {
					if c[0].Line != 5 {
						t.Errorf("line = %d, want 5", c[0].Line)
					}
				}
				if name == "no package" && c[0].Line != 3 {
					t.Errorf("line = %d, want 3 (the synthetic package clause must not shift lines)", c[0].Line)
				}
			case "invalid utf8":
				use := goreaderOne(t, obs, observe.KindCall, "use")
				if len(use.Args) != 2 || !strings.Contains(use.Args[0].Value, "\ufffd") {
					t.Errorf("args = %+v", use.Args)
				}
			}
		})
	}
}

func TestGoreaderReportsSyntaxErrors(t *testing.T) {
	t.Parallel()
	r := golang.New()
	res, err := r.ReadDetailed(context.Background(), observe.File{Path: "a.go", Lang: "go", Content: []byte("package p\nfunc g() { use(2) }\nfunc f() { use(1 }\n")})
	if err != nil {
		t.Fatal(err)
	}
	if res.SyntaxErrors == 0 || res.FirstError == "" {
		t.Errorf("syntax errors not reported: %+v", res)
	}
	found := false
	for _, o := range res.Observations {
		if o.Kind == observe.KindCall && o.Symbol == "use" && o.Line == 2 {
			found = true
		}
	}
	if !found {
		t.Errorf("call after the broken function was lost:\n%s", goreaderDump(res.Observations))
	}
	res, _ = r.ReadDetailed(context.Background(), observe.File{Path: "a.go", Lang: "go", Content: []byte("package p\n")})
	if res.SyntaxErrors != 0 {
		t.Errorf("clean file reported %d errors", res.SyntaxErrors)
	}
}

func TestGoreaderHonoursContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := golang.New().Read(ctx, observe.File{Path: "a.go", Lang: "go", Content: []byte("package p\n")})
	if err == nil {
		t.Fatal("cancelled context not reported")
	}
	// cancelled mid-walk: a big file
	var b bytes.Buffer
	b.WriteString("package p\nfunc f() {\n")
	for i := 0; i < 5000; i++ {
		b.WriteString("\tuse(1, 2, 3)\n")
	}
	b.WriteString("}\n")
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, err := golang.New().Read(ctx2, observe.File{Path: "a.go", Lang: "go", Content: b.Bytes()}); err == nil {
		t.Fatal("cancelled context not reported on a big file")
	}
}

func TestGoreaderDeterministic(t *testing.T) {
	t.Parallel()
	dir := goreaderCorpusDir(t)
	a, _ := goreaderCorpusRead(t, dir, "app/crypto.go")
	b, _ := goreaderCorpusRead(t, dir, "app/crypto.go")
	if goreaderDump(a) != goreaderDump(b) {
		t.Fatal("two reads differ")
	}
}

func TestGoreaderPathologicalInputsStayFast(t *testing.T) {
	t.Parallel()
	build := func(prefix, unit, suffix string, n int) string {
		return prefix + strings.Repeat(unit, n) + suffix
	}
	cases := map[string]string{
		"long call chain":    build("package p\nfunc f() { x", ".a()", " }\n", 30000),
		"nested calls":       build("package p\nfunc f() { ", "g(", strings.Repeat(")", 4000)+" }\n", 4000),
		"long concatenation": build("package p\nvar s = \"a\"", "+\"b\"", "\n", 100000),
		"const doubling":     goreaderDoublingConsts(5000),
		"many arguments":     build("package p\nfunc f() { use(", "1, ", "2) }\n", 50000),
		"many fields":        build("package p\nvar c = T{", "A: 1, ", "}\n", 20000),
	}
	for name, src := range cases {
		src := src
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 20e9)
			defer cancel()
			if _, err := observe.Checked(golang.New()).Read(ctx, observe.File{Path: "p.go", Lang: "go", Content: []byte(src)}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// goreaderDoublingConsts returns n consts where each is the previous one twice,
// so a fold without a size limit would need 2^n bytes.
func goreaderDoublingConsts(n int) string {
	var b strings.Builder
	b.WriteString("package p\nconst c0 = \"0123456789\"\n")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, "const c%d = c%d + c%d\n", i, i-1, i-1)
	}
	fmt.Fprintf(&b, "func f() { use(c%d) }\n", n-1)
	return b.String()
}
