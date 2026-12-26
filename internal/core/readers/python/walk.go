package python

import (
	"context"
	"strings"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
)

// walk.go: turns the syntax tree into observations.

type walker struct {
	ctx     context.Context
	f       observe.File
	src     string
	li      *lines.LineIndex
	out     []observe.Observation
	classes map[string]*scope
	ticks   int
}

func (w *walker) newObs(k observe.Kind, off int, sc *scope) observe.Observation {
	line, col := w.li.Position(off)
	o := w.f.New(k, line, col)
	if sc != nil {
		o.Function = sc.fn
		o.Class = sc.qual
	}
	return o
}

func (w *walker) text(e *expr) string {
	return w.span(e.start, e.end)
}

func (w *walker) span(s, e int) string {
	if s < 0 {
		s = 0
	}
	if e > len(w.src) {
		e = len(w.src)
	}
	if s >= e {
		return ""
	}
	return w.src[s:e]
}

func (w *walker) stmts(list []*stmt, sc *scope) {
	for _, st := range list {
		w.stmt(st, sc)
	}
}

func (w *walker) stmt(st *stmt, sc *scope) {
	w.tick()
	switch st.kind {
	case stImport:
		for _, sp := range st.imports {
			o := w.newObs(observe.KindImport, sp.pos, sc)
			o.Symbol, o.Value = sp.path, sp.alias
			w.out = append(w.out, o)
		}
	case stDocString:
		// a bare string statement is a docstring or a comment in disguise
	case stAssign:
		for _, e := range st.exprs {
			w.expr(e, sc, false) // annotation
		}
		captured := w.constObs(st, sc)
		if !captured {
			if st.value != nil && len(st.targets) == 1 && (st.targets[0].kind == eName || st.targets[0].kind == eAttr || st.targets[0].kind == eSubscript) {
				w.assignObs(st, sc)
			} else if st.value != nil {
				w.rebound(st.targets, sc) // unpacking or a chain: the values are not read
			}
		}
		for _, t := range st.targets {
			w.target(t, sc)
		}
		if st.value != nil {
			w.expr(st.value, sc, captured)
		}
	case stAug:
		w.rebound(st.targets, sc)
		for _, t := range st.targets {
			w.target(t, sc)
		}
		if st.value != nil {
			w.expr(st.value, sc, false)
		}
	case stExpr:
		for _, e := range st.exprs {
			w.expr(e, sc, false)
		}
		if st.value != nil {
			w.expr(st.value, sc, false)
		}
	case stDef, stClass:
		for _, e := range st.exprs {
			w.expr(e, sc, false)
		}
		if st.kind == stDef {
			w.defObs(st, sc)
		}
		if len(st.sig) > 0 {
			// defaults and annotations are evaluated in the enclosing scope but
			// sit inside the def: they report the def as their function
			view := *sc
			view.fn = st.name
			for _, e := range st.sig {
				w.expr(e, &view, false)
			}
		}
		if st.sc != nil {
			w.stmts(st.body, st.sc)
		} else {
			w.stmts(st.body, sc)
		}
	case stCompound:
		for _, e := range st.exprs {
			w.expr(e, sc, false)
		}
		// A single with-item binds its context-manager result to the alias.
		// Keep the source expression so clients can distinguish a Unix-socket
		// transport from a network session. Multiple items remain conservative.
		if st.keyword == "with" && len(st.exprs) == 1 && len(st.targets) == 1 && st.targets[0].kind == eName {
			t := st.targets[0]
			o := w.newObs(observe.KindAssignment, t.start, sc)
			o.Symbol = t.s
			o.Raw = observe.ClipRaw(w.span(st.start, st.exprs[0].end))
			o.Args = []observe.Arg{w.buildArg(&carg{val: st.exprs[0], start: st.exprs[0].start, end: st.exprs[0].end}, sc)}
			w.out = append(w.out, o)
		} else {
			w.rebound(st.targets, sc)
		}
		for _, t := range st.targets {
			w.target(t, sc)
		}
		w.stmts(st.body, sc)
	case stBlock:
		w.stmts(st.body, sc)
	default:
		for _, e := range st.exprs {
			w.expr(e, sc, false)
		}
	}
}

// constObs reports a constant observation for each UPPER_CASE name assigned at
// module or class level. It returns true when the right-hand side is carried by
// a constant observation (so it is not repeated as a literal).
func (w *walker) constObs(st *stmt, sc *scope) bool {
	if sc.kind == scFunc || st.value == nil {
		return false
	}
	captured := false
	for _, t := range st.targets {
		if t.kind != eName || !isConstName(t.s) {
			continue
		}
		o := w.newObs(observe.KindConstant, t.start, sc)
		o.Symbol = qualified(sc, t.s)
		o.Raw = observe.ClipRaw(w.span(st.start, st.end))
		var rec foldRec
		if v, ok := w.fold(st.value, sc, &rec); ok {
			o.Value = clipValue(v.text())
		}
		o.Env = w.envSetting(st.value, sc)
		w.out = append(w.out, o)
		captured = true
	}
	return captured
}

type envMatch struct {
	call   *expr
	helper string
}

func (w *walker) envSetting(root *expr, sc *scope) *observe.EnvSetting {
	var matches []envMatch
	w.findEnvLookups(root, sc, "", &matches)
	if len(matches) != 1 {
		return nil
	}
	m := matches[0]
	varArg := findCallArg(m.call.args, "key", 0)
	defArg := findCallArg(m.call.args, "default", 1)
	if varArg == nil || defArg == nil {
		return nil
	}
	if varArg.kind != eStr {
		return nil
	}
	varName, ok := literalText(varArg)
	if !ok || varName == "" {
		return nil
	}
	defVal, ok := literalDefault(defArg)
	if !ok {
		return nil
	}
	return &observe.EnvSetting{
		Var:     clipValue(varName),
		Default: clipValue(defVal),
		Helper:  m.helper,
	}
}

func (w *walker) findEnvLookups(e *expr, sc *scope, helper string, out *[]envMatch) {
	if e == nil {
		return
	}
	nextHelper := helper
	if e.kind == eCall {
		sym, _ := w.render(e.a, sc, 0)
		if sym == "os.getenv" || sym == "os.environ.get" {
			*out = append(*out, envMatch{call: e, helper: helper})
		} else if !isNonHelperCall(e, sym) {
			if sym != "" && sym != "?" {
				nextHelper = sym
			} else if d, ok := dotted(e.a); ok {
				nextHelper = d
			} else {
				nextHelper = observe.ClipRaw(w.text(e.a))
			}
		}
	}
	w.findEnvLookups(e.a, sc, nextHelper, out)
	w.findEnvLookups(e.b, sc, nextHelper, out)
	for _, a := range e.args {
		if a != nil {
			w.findEnvLookups(a.val, sc, nextHelper, out)
		}
	}
	for _, k := range e.kids {
		w.findEnvLookups(k, sc, nextHelper, out)
	}
	if e.str != nil {
		for _, p := range e.str.parts {
			w.findEnvLookups(p.hole, sc, nextHelper, out)
		}
	}
}

func isNonHelperCall(e *expr, sym string) bool {
	if sym == "bool" || sym == "str" {
		return true
	}
	if e.a != nil && e.a.kind == eAttr {
		switch e.a.s {
		case "lower", "upper", "strip":
			return true
		}
	}
	return false
}

func findCallArg(args []*carg, name string, pos int) *expr {
	for _, a := range args {
		if a != nil && a.name == name {
			return a.val
		}
	}
	if pos >= 0 && pos < len(args) && args[pos] != nil && args[pos].name == "" {
		return args[pos].val
	}
	return nil
}

func literalDefault(e *expr) (string, bool) {
	if e == nil {
		return "", false
	}
	switch e.kind {
	case eStr:
		return literalText(e)
	case eNum:
		return e.s, true
	case eConst:
		switch e.s {
		case "True", "False", "None":
			return e.s, true
		}
	case eUnary:
		if (e.s == "-" || e.s == "+") && e.a != nil && e.a.kind == eNum {
			return e.s + e.a.s, true
		}
	}
	return "", false
}

// defObs reports a function or method definition: its name, class and
// parameters. Calls inside the body report the def's name as their Function.
func (w *walker) defObs(st *stmt, sc *scope) {
	if st.name == "" { // "def" cut off before its name
		return
	}
	o := w.newObs(observe.KindDefinition, st.nameAt, sc)
	o.Symbol = st.name
	o.Function = st.name
	if sc != nil && sc.kind == scClass {
		o.Value = "method"
	}
	for _, p := range st.sigParams {
		o.Args = append(o.Args, observe.Arg{Kind: observe.ArgIdentifier, Value: p})
	}
	o.Raw = observe.ClipRaw("def " + st.name + "(" + strings.Join(st.sigParams, ", ") + ")")
	w.out = append(w.out, o)
}

// assignObs reports `name = expression` (simple name, attribute, or
// string-keyed subscript on the left) as an assignment observation. Constants
// at module or class level are reported by constObs instead. The right-hand
// side is built like a call argument.
func (w *walker) assignObs(st *stmt, sc *scope) {
	if st.value == nil || len(st.targets) != 1 {
		return
	}
	t := st.targets[0]
	var name string
	switch t.kind {
	case eName, eAttr:
		var ok bool
		name, ok = dotted(t)
		if !ok {
			return
		}
	case eSubscript:
		if len(t.kids) != 1 || t.kids[0].kind != eStr {
			return
		}
		key, ok := literalText(t.kids[0])
		if !ok || key == "" {
			return
		}
		base, ok := dotted(t.a)
		if !ok {
			return
		}
		name = base + "[" + key + "]"
	default:
		return
	}
	o := w.newObs(observe.KindAssignment, t.start, sc)
	o.Symbol = name
	o.Raw = observe.ClipRaw(w.span(st.start, st.end))
	o.Args = []observe.Arg{w.buildArg(&carg{val: st.value, start: st.value.start, end: st.value.end}, sc)}
	w.out = append(w.out, o)
}

// rebound reports names that get a value which is not read (x += y, a, b = f(),
// for x in ...), so that nothing takes an earlier value for the current one.
func (w *walker) rebound(targets []*expr, sc *scope) {
	for _, t := range targets {
		if t == nil {
			continue
		}
		switch t.kind {
		case eName:
			o := w.newObs(observe.KindAssignment, t.start, sc)
			o.Symbol = t.s
			o.Raw = t.s
			o.Args = []observe.Arg{{Kind: observe.ArgUnknown, Value: "?"}}
			w.out = append(w.out, o)
		case eSeq:
			w.rebound(t.kids, sc)
		}
	}
}

// target walks the parts of an assignment target that can hold calls.
func (w *walker) target(e *expr, sc *scope) {
	switch e.kind {
	case eName:
	case eSeq:
		for _, k := range e.kids {
			w.target(k, sc)
		}
	default:
		w.expr(e, sc, false)
	}
}

// expr walks an expression. captured says that e itself is already reported by
// its parent (a call argument or a constant value) so it must not be repeated
// as a literal; calls and nested expressions are always walked.
func (w *walker) expr(e *expr, sc *scope, captured bool) {
	if e == nil {
		return
	}
	w.tick()
	switch e.kind {
	case eCall:
		w.call(e, sc)
	case eStr:
		for _, p := range e.str.parts {
			if p.isHole && p.hole != nil {
				w.expr(p.hole, sc, false)
			}
		}
		if captured {
			return
		}
		var rec foldRec
		if v, ok := w.fold(e, sc, &rec); ok && v.kind != fInt {
			w.literal(e, sc, v.text())
		}
	case eNum:
		if !captured {
			w.literal(e, sc, e.s)
		}
	case eBin, eUnary:
		// comparison, boolean and other operators are never folded
		foldable := (e.kind == eUnary && (e.s == "-" || e.s == "+")) || (e.kind == eBin && isArith(e.s))
		if foldable {
			var rec foldRec
			if v, ok := w.fold(e, sc, &rec); ok && v.kind != fLit {
				if !captured {
					w.literal(e, sc, v.text())
				}
				return
			}
		}
		w.expr(e.a, sc, false)
		w.expr(e.b, sc, false)
	case eAttr:
		w.expr(e.a, sc, false)
	case eSubscript:
		w.expr(e.a, sc, false)
		for _, k := range e.kids {
			w.expr(k, sc, false)
		}
	default:
		for _, k := range e.kids {
			w.expr(k, sc, false)
		}
		w.expr(e.a, sc, false)
		w.expr(e.b, sc, false)
	}
}

func isArith(op string) bool {
	_, ok := binPrec[op]
	return ok
}

// literal reports a stand-alone string or number literal.
func (w *walker) literal(e *expr, sc *scope, value string) {
	if e.kind != eNum && isProse(value) {
		return
	}
	o := w.newObs(observe.KindLiteral, e.start, sc)
	o.Value = clipValue(value)
	o.Raw = observe.ClipRaw(w.text(e))
	w.out = append(w.out, o)
}

func (w *walker) call(e *expr, sc *scope) {
	sym, _ := w.render(e.a, sc, 0)
	o := w.newObs(observe.KindCall, e.a.start, sc) // the callee start, not an enclosing parenthesis
	o.Symbol = sym
	o.Raw = observe.ClipRaw(w.text(e))
	for _, a := range e.args {
		o.Args = append(o.Args, w.buildArg(a, sc))
	}
	w.out = append(w.out, o)
	w.expr(e.a, sc, false)
	for _, a := range e.args {
		w.expr(a.val, sc, a.star == 0)
	}
}

// dotted renders a plain name chain as written, without whitespace.
func dotted(e *expr) (string, bool) {
	switch e.kind {
	case eName:
		return e.s, true
	case eAttr:
		b, ok := dotted(e.a)
		if !ok {
			return "", false
		}
		return b + "." + e.s, true
	}
	return "", false
}

func (w *walker) buildArg(c *carg, sc *scope) observe.Arg {
	v := c.val
	line, _ := w.li.Position(c.start)
	a := observe.Arg{Name: c.name, Line: line}
	exprArg := func() observe.Arg {
		a.Kind = observe.ArgExpression
		a.Value = observe.ClipRaw(w.span(c.start, c.end))
		if c.name != "" {
			a.Value = observe.ClipRaw(w.text(v))
		}
		return a
	}
	if c.star > 0 {
		return exprArg()
	}
	lit := func(t observe.LitType, val string) observe.Arg {
		a.Kind, a.LitType, a.Value = observe.ArgLiteral, t, val
		return a
	}
	switch v.kind {
	case eStr:
		if s, ok := literalText(v); ok {
			return lit(observe.LitString, clipValue(s))
		}
		return w.foldedArg(a, v, sc, exprArg)
	case eNum:
		return lit(observe.LitNumber, v.s)
	case eConst:
		switch v.s {
		case "True", "False":
			return lit(observe.LitBool, v.s)
		case "None":
			return lit(observe.LitNull, v.s)
		}
	case eUnary:
		if (v.s == "-" || v.s == "+") && v.a.kind == eNum {
			return lit(observe.LitNumber, v.s+v.a.s)
		}
		return w.foldedArg(a, v, sc, exprArg)
	case eName, eAttr:
		if d, ok := dotted(v); ok {
			a.Kind, a.Value = observe.ArgIdentifier, d
			var rec foldRec
			if val, ok := w.fold(v, sc, &rec); ok && val.text() != "" && len(rec.consts) > 0 {
				a.Resolved = clipValue(val.text())
				a.Provenance = strings.Join(rec.consts, "; ")
			}
			return a
		}
	case eBin:
		return w.foldedArg(a, v, sc, exprArg)
	}
	return exprArg()
}

// foldedArg builds an expression argument and fills Resolved when the whole
// expression folds to a literal.
func (w *walker) foldedArg(a observe.Arg, v *expr, sc *scope, exprArg func() observe.Arg) observe.Arg {
	a = exprArg()
	if v.kind == eBin && !isArith(v.s) {
		return a
	}
	var rec foldRec
	if val, ok := w.fold(v, sc, &rec); ok && val.kind != fLit && val.text() != "" {
		a.Resolved = clipValue(val.text())
		a.Provenance = w.provenance(v, &rec)
	}
	return a
}

func (w *walker) run(list []*stmt) {
	mod := newScope(scModule, nil, "")
	w.prepare(list, mod)
	w.stmts(list, mod)
}
