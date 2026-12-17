package golang

import (
	"go/ast"
	"go/constant"
	"go/token"
	"strconv"
	"strings"

	"encrypinv/internal/core/observe"
)

// walker visits the syntax tree, keeping the path to the current node and the
// name of the enclosing function.
type walker struct {
	s      *state
	stack  []ast.Node
	fns    []string
	scopes []*typeScope
}

func (w *walker) parent(up int) ast.Node {
	i := len(w.stack) - 1 - up
	if i < 0 {
		return nil
	}
	return w.stack[i]
}

func (w *walker) function() string {
	if len(w.fns) == 0 {
		return ""
	}
	return w.fns[len(w.fns)-1]
}

func (w *walker) scope() *typeScope {
	if len(w.scopes) == 0 {
		return nil
	}
	return w.scopes[len(w.scopes)-1]
}

// Visit implements ast.Visitor.
func (w *walker) Visit(n ast.Node) ast.Visitor {
	if n == nil {
		w.stack = w.stack[:len(w.stack)-1]
		w.fns = w.fns[:len(w.fns)-1]
		w.scopes = w.scopes[:len(w.scopes)-1]
		w.s.scope = w.scope()
		return nil
	}
	s := w.s
	s.nodes++
	if s.nodes&255 == 0 && s.err == nil {
		s.err = s.ctx.Err()
	}
	if s.err != nil {
		return nil
	}

	fn := w.function()
	sc := w.scope()
	switch x := n.(type) {
	case *ast.ImportSpec:
		return nil // reported up front; its path is not a string literal observation
	case *ast.FuncDecl:
		fn = funcName(x)
		sc = s.funcDeclScope(x)
		s.scope = sc
		w.definition(x, fn)
	case *ast.FuncLit:
		if fn == "" {
			if vs, ok := w.parent(0).(*ast.ValueSpec); ok {
				for i, v := range vs.Values {
					if v == ast.Expr(x) && i < len(vs.Names) {
						fn = vs.Names[i].Name
					}
				}
			}
		}
		sc = s.funcLitScope(x, sc)
		s.scope = sc
	case *ast.Field:
		if x.Tag != nil {
			s.captured[x.Tag] = true
		}
	case *ast.CallExpr:
		w.call(x, fn)
	case *ast.SelectorExpr:
		w.reference(x, fn)
	case *ast.CompositeLit:
		w.composite(x, fn)
	case *ast.ValueSpec:
		if gd, ok := w.parent(0).(*ast.GenDecl); ok && gd.Tok == token.CONST {
			w.constSpec(x, fn)
		} else if ok && gd.Tok == token.VAR && fn != "" {
			if len(x.Names) == 1 && len(x.Values) == 1 {
				w.assignment(x.Names[0], x.Values[0], x.Pos(), x.End(), fn, observe.AssignDeclare)
			} else {
				raw0 := ""
				if len(x.Names) > 1 && len(x.Values) == 1 && isCallExpr(x.Values[0]) {
					raw0 = s.text(x.Pos(), x.End())
				}
				for i, n := range x.Names {
					raw := ""
					if i == 0 {
						raw = raw0
					}
					w.rebound(n, fn, observe.AssignDeclare, len(x.Values) == 0, raw)
				}
			}
		}
	case *ast.AssignStmt:
		w.assign(x, fn)
	case *ast.IncDecStmt:
		w.rebound(x.X, fn, "", false, "")
	case *ast.RangeStmt:
		w.rebound(x.Key, fn, observe.AssignDeclare, false, "")
		w.rebound(x.Value, fn, observe.AssignDeclare, false, "")
	case *ast.UnaryExpr:
		if x.Op == token.AND { // whoever gets the address may change the value
			w.rebound(x.X, fn, "", false, "")
		}
	case *ast.BasicLit:
		w.literal(x, fn)
	}
	w.stack = append(w.stack, n)
	w.fns = append(w.fns, fn)
	w.scopes = append(w.scopes, sc)
	return w
}

// funcName names a declaration: "Name", or "Type.Name" for a method.
func funcName(fd *ast.FuncDecl) string {
	if fd.Name == nil {
		return ""
	}
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		t := fd.Recv.List[0].Type
		for {
			switch x := t.(type) {
			case *ast.StarExpr:
				t = x.X
				continue
			case *ast.ParenExpr:
				t = x.X
				continue
			case *ast.IndexExpr:
				t = x.X
				continue
			case *ast.IndexListExpr:
				t = x.X
				continue
			case *ast.Ident:
				return x.Name + "." + fd.Name.Name
			}
			break
		}
	}
	return fd.Name.Name
}

// new starts an observation at p.
func (w *walker) new(k observe.Kind, p token.Pos, fn string) observe.Observation {
	line, col := w.s.at(p)
	o := w.s.f.New(k, line, col)
	o.Function = observe.Sanitize(fn)
	if i := strings.IndexByte(fn, '.'); i > 0 {
		o.Class = observe.Sanitize(fn[:i]) // methods are named Type.Name
	}
	return o
}

// call reports a call expression.
func (w *walker) call(x *ast.CallExpr, fn string) {
	s := w.s
	pos := s.start(x.Fun)
	if sel, ok := x.Fun.(*ast.SelectorExpr); ok && !simpleChain(sel) {
		pos = sel.Sel.Pos()
	}
	o := w.new(observe.KindCall, pos, fn)
	o.Symbol = s.name(x.Fun, 0)
	o.Raw = s.nodeText(x)
	for _, a := range x.Args {
		o.Args = append(o.Args, s.arg(a, ""))
	}
	s.out = append(s.out, o)
}

// isCallFun reports whether x is the callee of an immediately enclosing call
// expression (ignoring enclosing parentheses or generic index wrappers).
func (w *walker) isCallFun(x *ast.SelectorExpr) bool {
	var cur ast.Expr = x
	for i := len(w.stack) - 1; i >= 0; i-- {
		switch p := w.stack[i].(type) {
		case *ast.ParenExpr:
			if p.X == cur {
				cur = p
				continue
			}
		case *ast.IndexExpr:
			if p.X == cur {
				cur = p
				continue
			}
		case *ast.IndexListExpr:
			if p.X == cur {
				cur = p
				continue
			}
		case *ast.CallExpr:
			return p.Fun == cur
		}
		return false
	}
	return false
}

// reference emits a KindReference when x is a non-call selector rooted at a
// file import matching a knowledge-listed reference symbol.
func (w *walker) reference(x *ast.SelectorExpr, fn string) {
	if w.isCallFun(x) || len(w.s.data.References[Lang]) == 0 {
		return
	}
	id, ok := x.X.(*ast.Ident)
	if !ok {
		return
	}
	p, ok := w.s.importOf(id)
	if !ok {
		return
	}
	sym := observe.Sanitize(p) + "." + observe.Sanitize(x.Sel.Name)
	if !w.s.data.IsReference(Lang, sym) {
		return
	}
	o := w.new(observe.KindReference, x.Pos(), fn)
	o.Symbol = sym
	o.Raw = w.s.nodeText(x)
	w.s.out = append(w.s.out, o)
}

// simpleChain reports whether e is a dotted name rooted at an identifier.
func simpleChain(e ast.Expr) bool {
	for {
		switch x := e.(type) {
		case *ast.Ident:
			return true
		case *ast.SelectorExpr:
			e = x.X
		default:
			return false
		}
	}
}

// composite reports a composite literal of a named type as a call with named
// arguments, and each keyed field as a config-key.
func (w *walker) composite(x *ast.CompositeLit, fn string) {
	s := w.s
	typ := x.Type
	pos := x.Lbrace
	if typ == nil {
		typ = w.elidedType(x)
	} else {
		pos = typ.Pos()
	}
	sym := ""
	if typ != nil {
		sym = s.typeSymbol(typ)
	}
	if sym == "" {
		return
	}
	o := w.new(observe.KindCall, pos, fn)
	o.Symbol = sym
	o.Raw = s.nodeText(x)
	var keys []observe.Observation
	for _, el := range x.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			o.Args = append(o.Args, s.arg(el, ""))
			continue
		}
		name := ""
		field := ""
		switch k := kv.Key.(type) {
		case *ast.Ident:
			name, field = k.Name, k.Name
		case *ast.BasicLit:
			if k.Kind == token.STRING {
				name = capString(unquoteGo(k))
			} else {
				name = s.nodeText(k)
			}
		default:
			name = s.nodeText(kv.Key)
		}
		a := s.arg(kv.Value, observe.Sanitize(name))
		o.Args = append(o.Args, a)
		if field != "" {
			ck := w.new(observe.KindConfigKey, kv.Key.Pos(), fn)
			ck.Symbol = sym + "." + field
			ck.Value = argText(a)
			ck.Raw = s.nodeText(kv)
			keys = append(keys, ck)
		}
	}
	s.out = append(s.out, o)
	s.out = append(s.out, keys...)
}

// elidedType finds the element type of an enclosing slice, array or map
// literal for `{...}` elements written without a type.
func (w *walker) elidedType(x *ast.CompositeLit) ast.Expr {
	p := w.parent(0)
	isKey := false
	if kv, ok := p.(*ast.KeyValueExpr); ok {
		isKey = kv.Key == ast.Expr(x)
		p = w.parent(1)
	}
	outer, ok := p.(*ast.CompositeLit)
	if !ok || outer.Type == nil {
		return nil
	}
	switch t := outer.Type.(type) {
	case *ast.ArrayType:
		if !isKey {
			return t.Elt
		}
	case *ast.MapType:
		if isKey {
			return t.Key
		}
		return t.Value
	}
	return nil
}

// typeSymbol names a type expression that is a (possibly pointer to a)
// named type; "" for anonymous types such as []byte or map[string]int.
func (s *state) typeSymbol(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
			continue
		case *ast.ParenExpr:
			e = x.X
			continue
		case *ast.IndexExpr:
			e = x.X
			continue
		case *ast.IndexListExpr:
			e = x.X
			continue
		case *ast.Ident, *ast.SelectorExpr:
			if simpleChain(e) {
				return s.name(e, 0)
			}
		}
		return ""
	}
}

// argText is the text a one-line value of a config-key carries.
func argText(a observe.Arg) string {
	if a.Resolved != "" {
		return a.Resolved
	}
	return a.Value
}

// constSpec reports each name of a const spec.
func (w *walker) constSpec(vs *ast.ValueSpec, fn string) {
	s := w.s
	cs := s.consts[vs]
	if cs == nil {
		return
	}
	for _, v := range vs.Values {
		s.markLiterals(v)
	}
	for i, name := range vs.Names {
		if name.Name == "_" {
			continue
		}
		o := w.new(observe.KindConstant, name.Pos(), fn)
		o.Symbol = observe.Sanitize(name.Name)
		if v, ok := s.constValue(vs, i); ok {
			if str, ok := format(v); ok {
				o.Value = str
			}
		}
		switch {
		case !cs.implicit:
			o.Raw = "const " + s.nodeText(vs)
		case i < len(cs.values):
			o.Raw = "const " + name.Name + " = " + s.nodeText(cs.values[i]) + " (iota " + strconv.Itoa(cs.iota) + ")"
		default:
			o.Raw = "const " + name.Name
		}
		s.out = append(s.out, o)
	}
}

// definition reports a function or method declaration: its bare name, its
// receiver type as the class and its parameters in order.
func (w *walker) definition(x *ast.FuncDecl, fn string) {
	if x.Name == nil || x.Name.Name == "_" {
		return
	}
	o := w.new(observe.KindDefinition, x.Name.Pos(), fn)
	o.Symbol = observe.Sanitize(x.Name.Name)
	o.Class = ""
	if x.Recv != nil && len(x.Recv.List) > 0 {
		o.Value = "method"
		if i := strings.IndexByte(fn, '.'); i > 0 {
			o.Class = observe.Sanitize(fn[:i])
		}
	}
	var names []string
	if x.Type != nil && x.Type.Params != nil {
		for _, f := range x.Type.Params.List {
			prefix := ""
			if _, ok := f.Type.(*ast.Ellipsis); ok {
				prefix = "..."
			}
			if len(f.Names) == 0 {
				o.Args = append(o.Args, observe.Arg{Kind: observe.ArgIdentifier, Value: prefix + "_"})
				names = append(names, prefix+"_")
				continue
			}
			for _, n := range f.Names {
				o.Args = append(o.Args, observe.Arg{Kind: observe.ArgIdentifier, Value: observe.Sanitize(prefix + n.Name)})
				names = append(names, prefix+n.Name)
			}
		}
	}
	o.Raw = observe.ClipRaw("func " + observe.Sanitize(fn) + "(" + strings.Join(names, ", ") + ")")
	w.s.out = append(w.s.out, o)
}

// rebound reports a change of a name whose new value is not read, or a
// declaration without a value. When raw is non-empty (multi-name assignment
// from a single call), Raw carries it while the argument stays unknown.
func (w *walker) rebound(e ast.Expr, fn, how string, empty bool, raw string) {
	id, ok := e.(*ast.Ident)
	if !ok || id.Name == "_" || fn == "" {
		return
	}
	o := w.new(observe.KindAssignment, id.Pos(), fn)
	o.Symbol = observe.Sanitize(id.Name)
	o.Value = how
	if raw != "" {
		o.Raw = raw
	} else {
		o.Raw = o.Symbol
	}
	if empty {
		o.Args = []observe.Arg{{Kind: observe.ArgLiteral, LitType: observe.LitNull, Value: "nil"}}
	} else {
		o.Args = []observe.Arg{{Kind: observe.ArgUnknown, Value: "?"}}
	}
	w.s.out = append(w.s.out, o)
}

func isCallExpr(e ast.Expr) bool {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			break
		}
		e = p.X
	}
	_, ok := e.(*ast.CallExpr)
	return ok
}

// assignment reports `name := expr`, `name = expr` and `var name = expr` of
// one simple name inside a function as an assignment observation.
func (w *walker) assignment(name *ast.Ident, rhs ast.Expr, from, to token.Pos, fn, how string) {
	if name == nil || name.Name == "_" {
		return
	}
	s := w.s
	o := w.new(observe.KindAssignment, name.Pos(), fn)
	o.Symbol = observe.Sanitize(name.Name)
	o.Value = how
	o.Raw = s.text(from, to)
	// building the argument marks the literals below rhs as carried; an
	// assignment does not carry them (they are still reported on their own)
	var fresh []*ast.BasicLit
	ast.Inspect(rhs, func(n ast.Node) bool {
		if bl, ok := n.(*ast.BasicLit); ok && !s.captured[bl] {
			fresh = append(fresh, bl)
		}
		return true
	})
	o.Args = []observe.Arg{s.arg(rhs, "")}
	for _, bl := range fresh {
		delete(s.captured, bl)
	}
	s.out = append(s.out, o)
}

// assign reports `x.F = v` as a config-key, and `x := v` as an assignment.
func (w *walker) assign(x *ast.AssignStmt, fn string) {
	s := w.s
	if (x.Tok == token.ASSIGN || x.Tok == token.DEFINE) && len(x.Lhs) == 1 && len(x.Rhs) == 1 && fn != "" {
		if id, ok := x.Lhs[0].(*ast.Ident); ok {
			how := ""
			if x.Tok == token.DEFINE {
				how = observe.AssignDeclare
			}
			w.assignment(id, x.Rhs[0], x.Pos(), x.End(), fn, how)
			return
		}
	}
	// several names at once, or a compound assignment: the values are not read
	how := ""
	if x.Tok == token.DEFINE {
		how = observe.AssignDeclare
	}
	raw0 := ""
	if (x.Tok == token.ASSIGN || x.Tok == token.DEFINE) && len(x.Lhs) > 1 && len(x.Rhs) == 1 && fn != "" && isCallExpr(x.Rhs[0]) {
		raw0 = s.text(x.Pos(), x.End())
	}
	for i, l := range x.Lhs {
		raw := ""
		if i == 0 {
			raw = raw0
		}
		w.rebound(l, fn, how, false, raw)
	}
	if x.Tok != token.ASSIGN || len(x.Lhs) != len(x.Rhs) {
		return
	}
	for i, l := range x.Lhs {
		sel, ok := l.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		o := w.new(observe.KindConfigKey, sel.Pos(), fn)
		o.Symbol = s.name(sel, 0)
		o.Value = argText(s.arg(x.Rhs[i], ""))
		o.Raw = s.text(l.Pos(), x.Rhs[i].End())
		s.out = append(s.out, o)
	}
}

// literal reports a string literal that no other observation carries.
func (w *walker) literal(x *ast.BasicLit, fn string) {
	s := w.s
	if x.Kind != token.STRING || s.captured[x] {
		return
	}
	v := unquoteGo(x)
	if v == "" {
		return
	}
	o := w.new(observe.KindLiteral, x.Pos(), fn)
	o.Value = capString(v)
	o.Raw = s.nodeText(x)
	s.out = append(s.out, o)
}

// markLiterals marks every literal below e as carried by another observation.
func (s *state) markLiterals(e ast.Expr) {
	ast.Inspect(e, func(n ast.Node) bool {
		if bl, ok := n.(*ast.BasicLit); ok {
			s.captured[bl] = true
		}
		return true
	})
}

// unquoteGo decodes a string literal; the raw text between the quotes when
// the literal is malformed.
func unquoteGo(x *ast.BasicLit) string {
	v := constant.MakeFromLiteral(x.Value, token.STRING, 0)
	if v.Kind() == constant.String {
		return constant.StringVal(v)
	}
	return unquote(x.Value)
}

func (s *state) collectDecls(af *ast.File) {
	for _, d := range af.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, sp := range gd.Specs {
			if vs, ok := sp.(*ast.ValueSpec); ok {
				s.bindValueSpec(&s.pkgVars, vs)
			}
		}
	}
	ast.Inspect(af, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok {
			return true
		}
		st, ok := ts.Type.(*ast.StructType)
		if !ok || ts.Name == nil || ts.Name.Name == "" || ts.Name.Name == "_" || st.Fields == nil {
			return true
		}
		fields := s.structs[ts.Name.Name]
		if fields == nil {
			fields = &typeScope{}
			s.structs[ts.Name.Name] = fields
		}
		for _, f := range st.Fields.List {
			ref := s.typeRefOfExpr(f.Type)
			if len(f.Names) == 0 {
				if name := embeddedFieldName(f.Type); name != "" {
					fields.bind(name, ref)
				}
				continue
			}
			for _, id := range f.Names {
				fields.bind(id.Name, ref)
			}
		}
		return true
	})
}

func embeddedFieldName(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			return x.Sel.Name
		default:
			return ""
		}
	}
}

func (s *state) bindValueSpec(sc *typeScope, vs *ast.ValueSpec) {
	if vs.Type != nil {
		ref := s.typeRefOfExpr(vs.Type)
		for _, n := range vs.Names {
			sc.bind(n.Name, ref)
		}
		return
	}
	if len(vs.Values) == len(vs.Names) {
		for i, n := range vs.Names {
			sc.bind(n.Name, s.compositeTypeRef(vs.Values[i]))
		}
		return
	}
	for _, n := range vs.Names {
		sc.bind(n.Name, typeRef{})
	}
}

func (s *state) bindFieldList(sc *typeScope, fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		ref := s.typeRefOfExpr(f.Type)
		for _, id := range f.Names {
			sc.bind(id.Name, ref)
		}
	}
}

func (s *state) funcDeclScope(fd *ast.FuncDecl) *typeScope {
	sc := &typeScope{}
	s.bindFieldList(sc, fd.Recv)
	if fd.Type != nil {
		s.bindFieldList(sc, fd.Type.Params)
		s.bindFieldList(sc, fd.Type.Results)
	}
	s.collectBodyBindings(sc, fd.Body)
	return sc
}

func (s *state) funcLitScope(fl *ast.FuncLit, parent *typeScope) *typeScope {
	sc := &typeScope{parent: parent}
	if fl.Type != nil {
		s.bindFieldList(sc, fl.Type.Params)
		s.bindFieldList(sc, fl.Type.Results)
	}
	s.collectBodyBindings(sc, fl.Body)
	return sc
}

func (s *state) collectBodyBindings(sc *typeScope, body *ast.BlockStmt) {
	if body == nil {
		return
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.GenDecl:
			if x.Tok == token.VAR {
				for _, sp := range x.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						s.bindValueSpec(sc, vs)
					}
				}
				return false
			}
			if x.Tok == token.CONST {
				for _, sp := range x.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for _, id := range vs.Names {
							sc.bind(id.Name, typeRef{})
						}
					}
				}
				return false
			}
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE {
				if len(x.Lhs) == len(x.Rhs) {
					for i, l := range x.Lhs {
						if id, ok := l.(*ast.Ident); ok {
							sc.bind(id.Name, s.compositeTypeRef(x.Rhs[i]))
						}
					}
				} else {
					for _, l := range x.Lhs {
						if id, ok := l.(*ast.Ident); ok {
							sc.bind(id.Name, typeRef{})
						}
					}
				}
			}
		case *ast.RangeStmt:
			if x.Tok == token.DEFINE {
				if id, ok := x.Key.(*ast.Ident); ok {
					sc.bind(id.Name, typeRef{})
				}
				if id, ok := x.Value.(*ast.Ident); ok {
					sc.bind(id.Name, typeRef{})
				}
			}
		}
		return true
	})
}
