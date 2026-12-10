package golang

import (
	"go/ast"
	"go/constant"
	"go/token"
	"strconv"
)

// Limits that keep constant folding cheap on hostile input.
const (
	maxEvalSteps  = 20000 // nodes visited by one top-level evaluation
	maxEvalDepth  = 4000
	maxFoldString = 4096 // bytes of a folded string
	maxFoldBits   = 4096 // bits of a folded integer
	maxShift      = 4096
)

// constSpec describes one const spec of a group: the expressions it uses
// (inherited from the previous spec when it has none, as Go does) and its iota.
type constSpec struct {
	values   []ast.Expr
	iota     int
	implicit bool
}

type constKey struct {
	spec *ast.ValueSpec
	idx  int
}

type constResult struct {
	val  constant.Value
	ok   bool
	busy bool
}

// evaluator folds one constant expression.
type evaluator struct {
	s     *state
	iota  int // -1 outside a const declaration
	steps int
	refs  []string // consts used, as "const NAME at file:line"
}

func (s *state) newEval(iota int) *evaluator { return &evaluator{s: s, iota: iota} }

// fold evaluates e as a Go constant expression. ok is false when any part is
// not a constant of the same file.
func (ev *evaluator) fold(e ast.Expr) (v constant.Value, ok bool) {
	defer func() {
		if recover() != nil {
			v, ok = nil, false
		}
	}()
	return ev.eval(e, 0)
}

func (ev *evaluator) eval(e ast.Expr, depth int) (constant.Value, bool) {
	ev.steps++
	if ev.steps > maxEvalSteps || depth > maxEvalDepth {
		return nil, false
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		switch x.Kind {
		case token.STRING, token.INT, token.FLOAT, token.CHAR:
			v := constant.MakeFromLiteral(x.Value, x.Kind, 0)
			if v.Kind() == constant.Unknown {
				return nil, false
			}
			return capValue(v)
		}
		return nil, false
	case *ast.ParenExpr:
		return ev.eval(x.X, depth+1)
	case *ast.Ident:
		return ev.ident(x)
	case *ast.UnaryExpr:
		v, ok := ev.eval(x.X, depth+1)
		if !ok {
			return nil, false
		}
		switch x.Op {
		case token.ADD, token.SUB:
			if !numeric(v) {
				return nil, false
			}
		case token.XOR:
			if v.Kind() != constant.Int {
				return nil, false
			}
		case token.NOT:
			if v.Kind() != constant.Bool {
				return nil, false
			}
		default:
			return nil, false
		}
		return capValue(constant.UnaryOp(x.Op, v, 0))
	case *ast.BinaryExpr:
		l, ok := ev.eval(x.X, depth+1)
		if !ok {
			return nil, false
		}
		r, ok := ev.eval(x.Y, depth+1)
		if !ok {
			return nil, false
		}
		return binary(l, x.Op, r)
	case *ast.CallExpr:
		return ev.call(x, depth)
	}
	return nil, false
}

// call folds the few calls that are constants in Go: conversions to
// predeclared numeric and string types, and len of a string constant.
func (ev *evaluator) call(x *ast.CallExpr, depth int) (constant.Value, bool) {
	id, ok := x.Fun.(*ast.Ident)
	if !ok || id.Obj != nil || len(x.Args) != 1 || x.Ellipsis.IsValid() {
		return nil, false
	}
	switch id.Name {
	case "len", "string", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte", "rune", "float32", "float64":
	default:
		return nil, false // not a conversion: do not look at the argument
	}
	v, ok := ev.eval(x.Args[0], depth+1)
	if !ok {
		return nil, false
	}
	switch id.Name {
	case "len":
		if v.Kind() == constant.String {
			return constant.MakeInt64(int64(len(constant.StringVal(v)))), true
		}
	case "string":
		if v.Kind() == constant.String {
			return v, true
		}
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte", "rune":
		if i := constant.ToInt(v); i.Kind() == constant.Int {
			return i, true
		}
	case "float32", "float64":
		if numeric(v) {
			if f := constant.ToFloat(v); f.Kind() != constant.Unknown {
				return f, true
			}
		}
	}
	return nil, false
}

func numeric(v constant.Value) bool {
	k := v.Kind()
	return k == constant.Int || k == constant.Float
}

func capValue(v constant.Value) (constant.Value, bool) {
	switch v.Kind() {
	case constant.String:
		if len(constant.StringVal(v)) > maxFoldString {
			return nil, false
		}
	case constant.Int:
		if constant.BitLen(v) > maxFoldBits {
			return nil, false
		}
	case constant.Unknown, constant.Complex:
		return nil, false
	}
	return v, true
}

func binary(l constant.Value, op token.Token, r constant.Value) (constant.Value, bool) {
	lk, rk := l.Kind(), r.Kind()
	switch op {
	case token.SHL, token.SHR:
		li := constant.ToInt(l)
		ri := constant.ToInt(r)
		if li.Kind() != constant.Int || ri.Kind() != constant.Int || constant.Sign(ri) < 0 {
			return nil, false
		}
		n, exact := constant.Uint64Val(ri)
		if !exact || n > maxShift {
			return nil, false
		}
		return capValue(constant.Shift(li, op, uint(n)))
	case token.LAND, token.LOR:
		if lk != constant.Bool || rk != constant.Bool {
			return nil, false
		}
		return constant.BinaryOp(l, op, r), true
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		if lk == constant.String && rk == constant.String ||
			lk == constant.Bool && rk == constant.Bool && (op == token.EQL || op == token.NEQ) ||
			numeric(l) && numeric(r) {
			return constant.MakeBool(constant.Compare(l, op, r)), true
		}
		return nil, false
	case token.ADD:
		if lk == constant.String && rk == constant.String {
			return capValue(constant.BinaryOp(l, op, r))
		}
	}
	if !numeric(l) || !numeric(r) {
		return nil, false
	}
	switch op {
	case token.ADD, token.SUB, token.MUL:
		return capValue(constant.BinaryOp(l, op, r))
	case token.QUO:
		if constant.Sign(r) == 0 {
			return nil, false
		}
		if lk == constant.Int && rk == constant.Int {
			op = token.QUO_ASSIGN
		}
		return capValue(constant.BinaryOp(l, op, r))
	case token.REM, token.AND, token.OR, token.XOR, token.AND_NOT:
		if lk != constant.Int || rk != constant.Int {
			return nil, false
		}
		if op == token.REM && constant.Sign(r) == 0 {
			return nil, false
		}
		return capValue(constant.BinaryOp(l, op, r))
	}
	return nil, false
}

// ident resolves a name through the same-file const table.
func (ev *evaluator) ident(id *ast.Ident) (constant.Value, bool) {
	if id.Obj == nil {
		switch id.Name {
		case "true":
			return constant.MakeBool(true), true
		case "false":
			return constant.MakeBool(false), true
		case "iota":
			if ev.iota >= 0 {
				return constant.MakeInt64(int64(ev.iota)), true
			}
		}
		return nil, false
	}
	if id.Obj.Kind != ast.Con {
		return nil, false
	}
	vs, idx := ev.s.constDecl(id)
	if vs == nil {
		return nil, false
	}
	v, ok := ev.s.constValue(vs, idx)
	if !ok {
		return nil, false
	}
	ev.refs = append(ev.refs, ev.s.constRef(vs, idx))
	return v, true
}

// constDecl finds the const spec and the index of the name an identifier
// refers to.
func (s *state) constDecl(id *ast.Ident) (*ast.ValueSpec, int) {
	vs, ok := id.Obj.Decl.(*ast.ValueSpec)
	if !ok {
		return nil, 0
	}
	if _, known := s.consts[vs]; !known {
		return nil, 0
	}
	for i, n := range vs.Names {
		if n.Name == id.Name {
			return vs, i
		}
	}
	return nil, 0
}

func (s *state) constRef(vs *ast.ValueSpec, idx int) string {
	line, _ := s.at(vs.Names[idx].Pos())
	return "const " + vs.Names[idx].Name + " at " + s.f.Path + ":" + strconv.Itoa(line)
}

// constValue evaluates the idx-th name of a const spec, once.
func (s *state) constValue(vs *ast.ValueSpec, idx int) (constant.Value, bool) {
	key := constKey{vs, idx}
	if r, ok := s.memo[key]; ok {
		if r.busy {
			return nil, false // cycle
		}
		return r.val, r.ok
	}
	cs := s.consts[vs]
	if cs == nil || idx >= len(cs.values) {
		s.memo[key] = &constResult{}
		return nil, false
	}
	r := &constResult{busy: true}
	s.memo[key] = r
	ev := s.newEval(cs.iota)
	v, ok := ev.fold(cs.values[idx])
	r.busy, r.val, r.ok = false, v, ok
	return v, ok
}

// format renders a folded value the way Resolved and constant Value carry it.
// ok is false for values that cannot be shown (empty string, complex).
func format(v constant.Value) (string, bool) {
	switch v.Kind() {
	case constant.String:
		str := constant.StringVal(v)
		if str == "" {
			return "", false
		}
		return capString(str), true
	case constant.Int:
		return v.ExactString(), true
	case constant.Float:
		return v.String(), true
	case constant.Bool:
		return strconv.FormatBool(constant.BoolVal(v)), true
	}
	return "", false
}

// provenance describes where a folded value came from.
func provenance(refs []string) string {
	if len(refs) == 0 {
		return "constant expression of literals"
	}
	seen := map[string]bool{}
	out := ""
	for _, r := range refs {
		if seen[r] {
			continue
		}
		seen[r] = true
		if out != "" {
			out += ", "
		}
		out += r
	}
	return out
}
