// Package golang reads Go source files into observations with go/parser.
//
// It reports syntax only (see the observe package documentation): calls with
// their arguments, imports, string literals, constants, composite literals of
// named types and assignments to selector fields. It holds no algorithm
// knowledge and never executes anything.
//
// # What is reported
//
//	import      Symbol is the import path, Value the alias ("." for a dot
//	            import, "_" for a blank import, empty when there is none).
//	call        Symbol is the callee. A selector whose root is an imported
//	            package is qualified with the import path, so
//	            `import m "crypto/md5"; m.Sum(d)` is "crypto/md5.Sum" and
//	            `h.Write(x)` on a local value stays "h.Write". Args are the
//	            arguments in order; constants of the same file and constant
//	            expressions (concatenation, arithmetic, iota) are folded into
//	            Resolved with a Provenance.
//	call        A composite literal of a named type (`tls.Config{...}`) is
//	            reported as a call whose Symbol is the qualified type name and
//	            whose Args carry the field names in Arg.Name. The same fields
//	            are also reported one by one as config-key observations at the
//	            line of the field, with Symbol "<type>.<Field>".
//	config-key  An assignment `x.F = v` to a selector, Symbol is the selector
//	            (qualified when its root is an imported package), Value the
//	            folded value or the source text of v.
//	constant    A Go const (package level or local), Value its folded value
//	            when the right-hand side is constant-foldable.
//	literal     A string literal that is not an argument of a call, not a
//	            constant's value and not a struct tag. Empty strings are not
//	            reported.
//
// Function is the innermost enclosing named function or method ("T.Method"
// for methods). A function literal bound to a package-level var is named after
// that var; any other function literal belongs to the function around it.
//
// # Import resolution
//
// An import without alias is known locally by the last element of its path
// without a major version suffix (`math/rand/v2` is `rand`), which is the Go
// convention but not guaranteed: a package whose declared name differs from
// that element is not resolved and its selectors keep the name as written.
// A name declared in the file (parameter, variable, constant) shadows an
// import of the same name. Dot-imported names cannot be told from names of
// the same package declared in other files, so calls of them keep the name as
// written; the dot import itself is reported as an import observation.
package golang

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"strconv"
	"strings"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readerdata"
)

// Lang is the language name this reader is registered under.
const Lang = "go"

// maxLiteral caps the text kept for one string value.
const maxLiteral = 16 << 10

// Reader implements observe.Reader for Go. The zero value is ready to use and
// is safe for concurrent use.
type Reader struct {
	data readerdata.Data
}

// New returns a Go reader.
func New() *Reader { return &Reader{} }

// WithData returns a Go reader configured with knowledge-sourced tables.
func (r *Reader) WithData(d readerdata.Data) observe.Reader {
	return &Reader{data: d}
}

// Result is what ReadDetailed returns besides the observations.
type Result struct {
	Observations []observe.Observation
	// SyntaxErrors counts the syntax errors the parser reported. When it is
	// not zero the observations come from the part of the file that parsed.
	SyntaxErrors int
	// FirstError is the first syntax error, with its position, or "".
	FirstError string
}

// Read implements observe.Reader. Syntax errors are not an error: the
// observations of the part that parsed are returned with a nil error (use
// ReadDetailed to learn that the file was partial).
func (r *Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	res, err := r.ReadDetailed(ctx, f)
	return res.Observations, err
}

// ReadDetailed is Read plus the syntax error count of the file.
func (r *Reader) ReadDetailed(ctx context.Context, f observe.File) (res Result, err error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	var s *state
	defer func() {
		// Never panic on hostile input: keep what was read so far.
		if p := recover(); p != nil {
			if s != nil {
				observe.Sort(s.out)
				res.Observations = s.out
			}
			err = fmt.Errorf("golang reader: internal error reading %s: %v", f.Path, p)
		}
	}()

	fset := token.NewFileSet()
	src, delta := f.Content, 0
	af, perr := parser.ParseFile(fset, f.Path, src, parser.AllErrors)
	if perr != nil && (af == nil || ((af.Name == nil || af.Name.Name == "") && len(af.Decls) == 0)) {
		// Fragment without a package clause: the parser gives up after that
		// error. Retry with a synthetic clause in front.
		bom := 0
		if rest, had := lines.StripBOM(f.Content); had {
			bom = len(f.Content) - len(rest)
		}
		const prefix = "package _;"
		src2 := append([]byte(prefix), f.Content[bom:]...)
		fset2 := token.NewFileSet()
		af2, perr2 := parser.ParseFile(fset2, f.Path, src2, parser.AllErrors)
		if af2 != nil && len(af2.Decls) > 0 {
			fset, af, perr, src, delta = fset2, af2, perr2, src2, len(prefix)-bom
		}
	}
	if af == nil {
		return Result{}, nil
	}
	if perr != nil {
		if el, ok := perr.(scanner.ErrorList); ok {
			res.SyntaxErrors = len(el)
			if len(el) > 0 {
				res.FirstError = observe.Sanitize(el[0].Error())
			}
		} else {
			res.SyntaxErrors = 1
			res.FirstError = observe.Sanitize(perr.Error())
		}
	}

	tf := fset.File(af.Pos())
	if tf == nil {
		return res, nil
	}
	s = &state{
		ctx:      ctx,
		f:        f,
		tf:       tf,
		li:       lines.NewLineIndex(f.Content),
		src:      src,
		delta:    delta,
		data:     r.data,
		imports:  map[string]string{},
		ambig:    map[string]bool{},
		consts:   map[*ast.ValueSpec]*constSpec{},
		memo:     map[constKey]*constResult{},
		structs:  map[string]*typeScope{},
		captured: map[*ast.BasicLit]bool{},
		starts:   map[ast.Expr]token.Pos{},
	}
	s.prepare(af)
	w := &walker{s: s}
	ast.Walk(w, af)
	if s.err != nil {
		return Result{}, s.err
	}
	observe.Sort(s.out)
	res.Observations = s.out
	return res, nil
}

// state is the per-file working data.
type state struct {
	ctx   context.Context
	f     observe.File
	tf    *token.File
	li    *lines.LineIndex
	src   []byte // what the parser saw; token offsets index into it
	delta int    // len(src) - len(f.Content) at the start of the file
	data  readerdata.Data
	err   error
	nodes int

	imports map[string]string // local name -> import path
	ambig   map[string]bool   // local names imported twice with different paths
	dots    int               // number of dot imports

	consts   map[*ast.ValueSpec]*constSpec
	memo     map[constKey]*constResult
	structs  map[string]*typeScope  // struct name -> field -> type
	pkgVars  typeScope              // package-level var -> type
	scope    *typeScope             // active function/closure type scope
	captured map[*ast.BasicLit]bool // literals already reported as an argument or constant
	starts   map[ast.Expr]token.Pos // see start

	out []observe.Observation
}

// prepare reads imports and the const table.
func (s *state) prepare(af *ast.File) {
	for _, spec := range af.Imports {
		if spec == nil || spec.Path == nil {
			continue
		}
		path := unquote(spec.Path.Value)
		if path == "" {
			continue
		}
		alias := ""
		if spec.Name != nil {
			alias = spec.Name.Name
		}
		line, col := s.at(spec.Pos())
		o := s.f.New(observe.KindImport, line, col)
		o.Symbol = observe.Sanitize(path)
		o.Value = observe.Sanitize(alias)
		o.Raw = s.text(spec.Pos(), spec.End())
		s.out = append(s.out, o)

		local := alias
		switch alias {
		case "_":
			continue
		case ".":
			s.dots++
			continue
		case "":
			local = defaultName(path)
		}
		if local == "" {
			continue
		}
		if prev, dup := s.imports[local]; dup && prev != path {
			s.ambig[local] = true
		}
		s.imports[local] = path
	}

	ast.Inspect(af, func(n ast.Node) bool {
		gd, ok := n.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			return true
		}
		var prev []ast.Expr
		for i, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			vals := vs.Values
			implicit := false
			if len(vals) > 0 {
				prev = vals
			} else {
				vals, implicit = prev, true
			}
			s.consts[vs] = &constSpec{values: vals, iota: i, implicit: implicit}
		}
		return true
	})

	s.collectDecls(af)
}

// defaultName is the name an unaliased import is known by in the importing
// file, by Go convention: the last path element without a major version.
func defaultName(path string) string {
	elems := strings.Split(path, "/")
	last := elems[len(elems)-1]
	if len(elems) > 1 && isMajorVersion(last) {
		last = elems[len(elems)-2]
	}
	if strings.HasPrefix(path, "gopkg.in/") {
		if i := strings.LastIndex(last, ".v"); i > 0 && isMajorVersion(last[i+1:]) {
			last = last[:i]
		}
	}
	if !isIdent(last) {
		last = strings.TrimPrefix(last, "go-")
		last = strings.TrimSuffix(last, "-go")
		last = strings.TrimSuffix(last, ".go")
	}
	if !isIdent(last) || last == "_" {
		return ""
	}
	return last
}

func isMajorVersion(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	_, err := strconv.Atoi(s[1:])
	return err == nil
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= 0x80:
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func unquote(lit string) string {
	if u, err := strconv.Unquote(lit); err == nil {
		return u
	}
	return strings.Trim(lit, "\"`")
}

// off converts a token position to an offset into the original content.
func (s *state) off(p token.Pos) int {
	if !p.IsValid() {
		return 0
	}
	o := int(p) - s.tf.Base() - s.delta
	if o < 0 {
		return 0
	}
	if o > len(s.f.Content) {
		return len(s.f.Content)
	}
	return o
}

// at returns the 1-based line and byte column of p.
func (s *state) at(p token.Pos) (line, col int) { return s.li.Position(s.off(p)) }

// text returns the clipped source text between two positions.
func (s *state) text(from, to token.Pos) string {
	a := int(from) - s.tf.Base()
	b := int(to) - s.tf.Base()
	if a < 0 {
		a = 0
	}
	if b > len(s.src) {
		b = len(s.src)
	}
	if a >= b {
		return ""
	}
	cut := false
	if b-a > maxSource {
		b, cut = a+maxSource, true
	}
	t := observe.ClipRaw(string(s.src[a:b]))
	if cut && !strings.HasSuffix(t, "...") {
		t += "..."
	}
	return t
}

func (s *state) nodeText(n ast.Node) string {
	if e, ok := n.(ast.Expr); ok {
		return s.text(s.start(e), e.End())
	}
	return s.text(n.Pos(), n.End())
}

// start is e.Pos() for expressions. ast's Pos of a call, selector or index
// chain walks down the whole chain, which makes a thousand-link chain
// quadratic when every link asks; the result is cached along the chain.
func (s *state) start(e ast.Expr) token.Pos {
	var path []ast.Expr
	var p token.Pos
	for {
		if c, ok := s.starts[e]; ok {
			p = c
			break
		}
		var next ast.Expr
		switch x := e.(type) {
		case *ast.CallExpr:
			next = x.Fun
		case *ast.SelectorExpr:
			next = x.X
		case *ast.IndexExpr:
			next = x.X
		case *ast.IndexListExpr:
			next = x.X
		case *ast.SliceExpr:
			next = x.X
		case *ast.TypeAssertExpr:
			next = x.X
		case *ast.BinaryExpr:
			next = x.X
		}
		if next == nil {
			p = e.Pos()
			break
		}
		path = append(path, e)
		e = next
	}
	for _, n := range path {
		s.starts[n] = p
	}
	return p
}

// capString limits a string value to maxLiteral bytes on a rune boundary.
func capString(v string) string {
	v = observe.Sanitize(v)
	if len(v) <= maxLiteral {
		return v
	}
	cut := maxLiteral
	for cut > 0 && !runeStart(v[cut]) {
		cut--
	}
	return v[:cut] + "..."
}

func runeStart(b byte) bool { return b&0xC0 != 0x80 }
