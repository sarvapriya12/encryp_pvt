package golang

import (
	"go/ast"
	"go/token"
	"strings"

	"encrypinv/internal/core/observe"
)

// maxNameDepth bounds how much of a call chain a symbol spells out.
const maxNameDepth = 24

// importOf returns the import path an identifier names, when it is an import
// of this file and not shadowed by a declaration.
func (s *state) importOf(id *ast.Ident) (string, bool) {
	if id.Obj != nil || s.ambig[id.Name] {
		return "", false
	}
	p, ok := s.imports[id.Name]
	return p, ok
}

// name spells a callee or a type: an identifier, a selector whose root is an
// imported package qualified with the import path, otherwise the name as
// written.
func (s *state) name(e ast.Expr, depth int) string {
	if depth > maxNameDepth {
		return "..."
	}
	switch x := e.(type) {
	case *ast.Ident:
		return observe.Sanitize(x.Name)
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			if p, ok := s.importOf(id); ok {
				return observe.Sanitize(p) + "." + observe.Sanitize(x.Sel.Name)
			}
		}
		if t := s.typeOf(x.X); t.imported && t.name != "" {
			return t.name + "." + observe.Sanitize(x.Sel.Name)
		}
		return s.name(x.X, depth+1) + "." + observe.Sanitize(x.Sel.Name)
	case *ast.CallExpr:
		return s.name(x.Fun, depth+1) + "()"
	case *ast.IndexExpr:
		return s.name(x.X, depth+1)
	case *ast.IndexListExpr:
		return s.name(x.X, depth+1)
	case *ast.ParenExpr:
		return s.name(x.X, depth+1)
	case *ast.StarExpr:
		return "*" + s.name(x.X, depth+1)
	case *ast.FuncLit:
		return "func literal"
	}
	if t := s.nodeText(e); t != "" {
		return t
	}
	return "?"
}

// dotted spells a selector chain rooted at an identifier as written ("" if e
// is not one).
func dotted(e ast.Expr) string {
	var parts []string
	for {
		switch x := e.(type) {
		case *ast.Ident:
			parts = append(parts, x.Name)
			for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
				parts[i], parts[j] = parts[j], parts[i]
			}
			return observe.Sanitize(strings.Join(parts, "."))
		case *ast.SelectorExpr:
			parts = append(parts, x.Sel.Name)
			e = x.X
		default:
			return ""
		}
	}
}

// arg classifies one argument (or one field of a composite literal).
func (s *state) arg(e ast.Expr, name string) observe.Arg {
	a := observe.Arg{Name: name}
	switch x := e.(type) {
	case *ast.BasicLit:
		s.captured[x] = true
		a.Kind = observe.ArgLiteral
		if x.Kind == token.STRING {
			a.LitType = observe.LitString
			a.Value = capString(unquoteGo(x))
		} else {
			a.LitType = observe.LitNumber
			a.Value = observe.ClipRaw(x.Value)
		}
		return a
	case *ast.BadExpr:
		a.Kind = observe.ArgUnknown
		a.Value = s.nodeText(x)
		return a
	case *ast.UnaryExpr:
		// -1 and +1 are literals as far as a reader is concerned.
		if bl, ok := x.X.(*ast.BasicLit); ok && (x.Op == token.SUB || x.Op == token.ADD) &&
			(bl.Kind == token.INT || bl.Kind == token.FLOAT) {
			a.Kind = observe.ArgLiteral
			a.LitType = observe.LitNumber
			a.Value = observe.ClipRaw(x.Op.String() + bl.Value)
			if x.Op == token.ADD {
				a.Value = observe.ClipRaw(bl.Value)
			}
			return a
		}
	case *ast.Ident:
		if x.Obj == nil {
			switch x.Name {
			case "true", "false":
				a.Kind, a.LitType, a.Value = observe.ArgLiteral, observe.LitBool, x.Name
				return a
			case "nil":
				a.Kind, a.LitType, a.Value = observe.ArgLiteral, observe.LitNull, "nil"
				return a
			}
		}
		a.Kind = observe.ArgIdentifier
		a.Value = observe.Sanitize(x.Name)
		s.resolve(&a, e)
		return a
	case *ast.SelectorExpr:
		if d := dotted(x); d != "" {
			a.Kind = observe.ArgIdentifier
			a.Value = d
			return a
		}
	}
	a.Kind = observe.ArgExpression
	a.Value = s.nodeText(e)
	if a.Value == "" {
		a.Kind, a.Value = observe.ArgUnknown, "?"
		return a
	}
	if s.resolve(&a, e) {
		s.markLiterals(e)
	}
	return a
}

// resolve folds e into a.Resolved when it is a constant expression of this
// file. It reports whether it did.
func (s *state) resolve(a *observe.Arg, e ast.Expr) bool {
	ev := s.newEval(-1)
	v, ok := ev.fold(e)
	if !ok {
		return false
	}
	str, ok := format(v)
	if !ok {
		return false
	}
	a.Resolved = str
	a.Provenance = provenance(ev.refs)
	return true
}

type typeRef struct {
	name     string
	imported bool
}

type typeSlot struct {
	ref      typeRef
	conflict bool
}

type typeScope struct {
	parent *typeScope
	slots  map[string]typeSlot
}

func (sc *typeScope) bind(name string, ref typeRef) {
	if name == "" || name == "_" {
		return
	}
	if sc.slots == nil {
		sc.slots = map[string]typeSlot{}
	}
	prev, ok := sc.slots[name]
	if !ok {
		if ref.name == "" {
			sc.slots[name] = typeSlot{conflict: true}
		} else {
			sc.slots[name] = typeSlot{ref: ref}
		}
		return
	}
	if prev.conflict || ref.name == "" || prev.ref != ref {
		sc.slots[name] = typeSlot{conflict: true}
	}
}

func (sc *typeScope) get(name string) (typeRef, bool) {
	if sc == nil {
		return typeRef{}, false
	}
	sl, ok := sc.slots[name]
	if !ok {
		return typeRef{}, false
	}
	if sl.conflict {
		return typeRef{}, true
	}
	return sl.ref, true
}

func unwrapTypeTerm(e ast.Expr) ast.Expr {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		default:
			return e
		}
	}
}

func (s *state) typeRefOfExpr(e ast.Expr) typeRef {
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
			return typeRef{name: observe.Sanitize(x.Name)}
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				if p, ok := s.importOf(id); ok {
					return typeRef{name: observe.Sanitize(p) + "." + observe.Sanitize(x.Sel.Name), imported: true}
				}
			}
			return typeRef{}
		default:
			return typeRef{}
		}
	}
}

func (s *state) compositeTypeRef(e ast.Expr) typeRef {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				e = x.X
				continue
			}
			return typeRef{}
		case *ast.CompositeLit:
			if x.Type == nil {
				return typeRef{}
			}
			return s.typeRefOfExpr(x.Type)
		default:
			return typeRef{}
		}
	}
}

func (s *state) lookupVar(name string) typeRef {
	for sc := s.scope; sc != nil; sc = sc.parent {
		if ref, ok := sc.get(name); ok {
			return ref
		}
	}
	ref, _ := s.pkgVars.get(name)
	return ref
}

// typeOf returns the declared type of e for selector qualification: a typed
// variable/parameter/receiver or one struct field on a local struct variable.
func (s *state) typeOf(e ast.Expr) typeRef {
	switch x := unwrapTypeTerm(e).(type) {
	case *ast.Ident:
		if _, isImp := s.importOf(x); isImp {
			return typeRef{}
		}
		return s.lookupVar(x.Name)
	case *ast.SelectorExpr:
		id, ok := unwrapTypeTerm(x.X).(*ast.Ident)
		if !ok {
			return typeRef{}
		}
		if _, isImp := s.importOf(id); isImp {
			return typeRef{}
		}
		base := s.lookupVar(id.Name)
		if base.name == "" || base.imported {
			return typeRef{}
		}
		fields := s.structs[base.name]
		if fields == nil {
			return typeRef{}
		}
		ref, _ := fields.get(x.Sel.Name)
		return ref
	}
	return typeRef{}
}
