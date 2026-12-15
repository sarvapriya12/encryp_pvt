package java

import (
	"strconv"
	"strings"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
)

// maxDepth bounds recursion on hostile input (deeply nested expressions).
const maxDepth = 4000

var classKinds = map[string]bool{
	"class_declaration":           true,
	"interface_declaration":       true,
	"enum_declaration":            true,
	"record_declaration":          true,
	"annotation_type_declaration": true,
}

var numberKinds = map[string]bool{
	"decimal_integer_literal":        true,
	"hex_integer_literal":            true,
	"octal_integer_literal":          true,
	"binary_integer_literal":         true,
	"decimal_floating_point_literal": true,
	"hex_floating_point_literal":     true,
}

// scopeKinds open a lexical scope for locals.
var scopeKinds = map[string]bool{
	"block": true, "constructor_body": true, "for_statement": true,
	"switch_block": true, "try_with_resources_statement": true,
}

type fieldInfo struct {
	name, typ, class string
	final, static    bool
	value            *node
	x                *fx // pre-built initializer (tokenizer fallback); nil when value is used
	line             int
	state            uint8 // 0 not evaluated, 1 evaluating, 2 done
	val              fval
	prov             []string
	ok               bool
}

type varInfo struct {
	typ  string
	cv   *fval
	prov []string
	// x is a final local's initializer, folded lazily (tokenizer fallback).
	x    *fx
	cls  string
	busy bool
	name string
	line int
}

// extractor walks one parsed tree and produces observations. It is used from
// a single goroutine.
type extractor struct {
	f    observe.File
	src  []byte
	base int // bytes stripped from the start of the file (BOM)
	li   *lines.LineIndex
	imp  *imports
	pkg  string

	obs      []observe.Observation
	errNodes int

	classStack []string
	fields     map[string]map[string]*fieldInfo
	// A same-class method's declared return type can qualify a chained call
	// such as factory().generateSecret(...). An overload with a different type
	// is deliberately left unresolved.
	methodReturns map[string]map[string]string
	classPaths    []string
	collected     map[int]bool
	scopes        []map[string]*varInfo
	fn            string
	inLambda      bool
	captured      map[[2]int]bool
	trace         *[][2]int // when set, capture records the keys it adds
	depth         int
}

func newExtractor(f observe.File, src []byte, base int) *extractor {
	return &extractor{
		f: f, src: src, base: base,
		li:            lines.NewLineIndex(f.Content),
		imp:           newImports(),
		fields:        map[string]map[string]*fieldInfo{},
		methodReturns: map[string]map[string]string{},
		collected:     map[int]bool{},
		captured:      map[[2]int]bool{},
	}
}

// extractTree is the entry point for a parsed tree.
func extractTree(f observe.File, src []byte, base int, root *node) (obs []observe.Observation, errNodes int) {
	e := newExtractor(f, src, base)
	e.collectProgram(root)
	e.walk(root)
	return e.obs, e.errNodes
}

// ---- helpers ---------------------------------------------------------------

func (e *extractor) text(n *node) string {
	if n == nil || n.start < 0 || n.end > len(e.src) || n.start > n.end {
		return ""
	}
	return string(e.src[n.start:n.end])
}

// nameText is the text of an identifier-like node with white space and
// comments between segments dropped.
func (e *extractor) nameText(n *node) string {
	if parts, ok := e.chainOf(n); ok {
		return strings.Join(parts, ".")
	}
	return strings.Join(strings.Fields(e.text(n)), "")
}

func (e *extractor) classPath() string { return strings.Join(e.classStack, ".") }

func parentPath(p string) string {
	if i := strings.LastIndexByte(p, '.'); i >= 0 {
		return p[:i]
	}
	return ""
}

func (e *extractor) add(kind observe.Kind, n *node, sym, val, raw string, args []observe.Arg) {
	e.addAt(kind, n.start, sym, val, raw, args)
}

func (e *extractor) addAt(kind observe.Kind, off int, sym, val, raw string, args []observe.Arg) {
	if sym == "" && kind != observe.KindLiteral {
		sym = "<unknown>" // an unparseable callee: keep the observation, never drop it
	}
	for i := range args {
		args[i].Value = observe.Sanitize(args[i].Value)
		args[i].Resolved = observe.Sanitize(args[i].Resolved)
		args[i].Provenance = observe.Sanitize(args[i].Provenance)
	}
	line, col := e.li.Position(off + e.base)
	o := observe.Observation{
		Kind: kind, Lang: e.f.Lang, File: e.f.Path, Line: line, Col: col,
		Function: observe.Sanitize(e.fn), Class: observe.Sanitize(e.classPath()), Symbol: observe.Sanitize(sym),
		Value: observe.Sanitize(val), Raw: observe.ClipRaw(raw), Args: args,
	}
	e.obs = append(e.obs, o)
}

func (e *extractor) lineOf(n *node) int {
	l, _ := e.li.Position(n.start + e.base)
	return l
}

func (e *extractor) display(line int) string {
	return e.f.Path + ":" + strconv.Itoa(line)
}

func (e *extractor) pushScope() { e.scopes = append(e.scopes, map[string]*varInfo{}) }
func (e *extractor) popScope() {
	if len(e.scopes) > 0 {
		e.scopes = e.scopes[:len(e.scopes)-1]
	}
}
func (e *extractor) declare(name string, v *varInfo) {
	if name == "" {
		return
	}
	if len(e.scopes) == 0 {
		e.pushScope()
	}
	e.scopes[len(e.scopes)-1][name] = v
}

// chainOf returns the dotted name parts of an identifier, this/super, a field
// access or a scoped identifier built only from names.
func (e *extractor) chainOf(n *node) ([]string, bool) {
	if n == nil {
		return nil, false
	}
	switch n.kind {
	case "identifier", "type_identifier", "this", "super":
		return []string{e.text(n)}, true
	case "field_access":
		p, ok := e.chainOf(n.field("object"))
		if !ok {
			return nil, false
		}
		f := n.field("field")
		if f == nil {
			return nil, false
		}
		return append(p, e.text(f)), true
	case "scoped_identifier", "scoped_type_identifier":
		var parts []string
		for _, k := range n.kids {
			if !k.named || isComment(k.kind) {
				continue
			}
			switch k.kind {
			case "identifier", "type_identifier":
				parts = append(parts, e.text(k))
			case "scoped_identifier", "scoped_type_identifier":
				p, ok := e.chainOf(k)
				if !ok {
					return nil, false
				}
				parts = append(parts, p...)
			default:
				return nil, false
			}
		}
		return parts, len(parts) > 0
	}
	return nil, false
}

// ---- collection pass ---------------------------------------------------------

func (e *extractor) collectProgram(root *node) {
	if root == nil {
		return
	}
	for _, k := range root.kids {
		switch k.kind {
		case "package_declaration":
			for _, c := range k.kids {
				if c.kind == "identifier" || c.kind == "scoped_identifier" {
					e.pkg = e.nameText(c)
				}
			}
		case "import_declaration":
			e.collectImport(k)
		case "ERROR":
			// imports and types may still be readable inside an error node
			e.collectProgram(k)
		default:
			if classKinds[k.kind] {
				if nm := k.field("name"); nm != nil {
					e.collectClass(k, e.text(nm))
				}
			}
		}
	}
}

func (e *extractor) collectImport(n *node) {
	static, wild := false, false
	var path *node
	for _, k := range n.kids {
		switch k.kind {
		case "static":
			static = true
		case "asterisk":
			wild = true
		case "identifier", "scoped_identifier":
			path = k
		}
	}
	if path == nil {
		return
	}
	p := e.nameText(path)
	e.imp.add(p, static, wild)
	sym := p
	if wild {
		sym += ".*"
	}
	e.add(observe.KindImport, n, sym, "", e.text(n), nil)
}

func (e *extractor) collectClass(n *node, path string) {
	if n == nil || e.collected[n.start] {
		return
	}
	e.collected[n.start] = true
	e.classPaths = append(e.classPaths, path)
	if params := n.field("parameters"); params != nil && n.kind == "record_declaration" {
		for _, p := range params.kids {
			if p.kind == "formal_parameter" {
				e.addField(&fieldInfo{name: e.text(p.field("name")), typ: typeBase(e.text(p.field("type"))), class: path, line: e.lineOf(p)})
			}
		}
	}
	e.collectMembers(n.field("body"), path)
}

func (e *extractor) collectMembers(container *node, path string) {
	if container == nil {
		return
	}
	for _, k := range container.kids {
		switch {
		case k.kind == "field_declaration" || k.kind == "constant_declaration":
			e.collectField(k, path)
		case k.kind == "method_declaration":
			if nm := k.field("name"); nm != nil {
				name, typ := e.text(nm), typeBase(e.text(k.field("type")))
				if e.methodReturns[path] == nil {
					e.methodReturns[path] = map[string]string{}
				}
				if old, seen := e.methodReturns[path][name]; seen && old != typ {
					e.methodReturns[path][name] = ""
				} else if !seen {
					e.methodReturns[path][name] = typ
				}
			}
		case classKinds[k.kind]:
			if nm := k.field("name"); nm != nil {
				e.collectClass(k, path+"."+e.text(nm))
			}
		case k.kind == "enum_body_declarations":
			e.collectMembers(k, path)
		}
	}
}

func modifierSet(n *node) (static, final bool) {
	if n == nil {
		return
	}
	m := n.firstKind("modifiers")
	if m == nil {
		return
	}
	for _, k := range m.kids {
		switch k.kind {
		case "static":
			static = true
		case "final":
			final = true
		}
	}
	return
}

func (e *extractor) collectField(n *node, path string) {
	static, final := modifierSet(n)
	if n.kind == "constant_declaration" {
		static, final = true, true
	}
	typ := typeBase(e.text(n.field("type")))
	for _, k := range n.kids {
		if k.kind != "variable_declarator" {
			continue
		}
		t := typ
		if k.field("dimensions") != nil || k.firstKind("dimensions") != nil {
			t = ""
		}
		e.addField(&fieldInfo{
			name: e.text(k.field("name")), typ: t, class: path, final: final, static: static,
			value: k.field("value"), line: e.lineOf(k.field("name")),
		})
	}
}

func (e *extractor) addField(fi *fieldInfo) {
	if fi.name == "" {
		return
	}
	m := e.fields[fi.class]
	if m == nil {
		m = map[string]*fieldInfo{}
		e.fields[fi.class] = m
	}
	if _, dup := m[fi.name]; !dup {
		m[fi.name] = fi
	}
}

// ---- constant lookup -----------------------------------------------------------

// lookupIn returns a lookup that resolves names as seen from class cls with
// the given local scopes.
func (e *extractor) lookupIn(cls string, scopes []map[string]*varInfo) lookupFunc {
	return func(ref []string) (fval, []string, bool) {
		if len(ref) == 0 {
			return fval{}, nil, false
		}
		name := ref[len(ref)-1]
		if len(ref) == 1 {
			for i := len(scopes) - 1; i >= 0; i-- {
				if v, ok := scopes[i][name]; ok {
					if v.cv == nil && v.x != nil && !v.busy {
						v.busy = true
						var used []string
						if val, ok := fold(v.x, e.lookupIn(v.cls, scopes[:i]), &used, 0); ok {
							v.cv = &val
							v.prov = append([]string{"const " + v.name + " at " + e.display(v.line)}, used...)
						}
						v.busy = false
					}
					if v.cv != nil {
						return *v.cv, v.prov, true
					}
					return fval{}, nil, false // shadowed by a non-constant local
				}
			}
			for p := cls; ; p = parentPath(p) {
				if fi := e.fields[p][name]; fi != nil {
					return e.evalField(fi)
				}
				if p == "" {
					break
				}
			}
			return fval{}, nil, false
		}
		q := strings.Join(ref[:len(ref)-1], ".")
		if q == "this" {
			if fi := e.fields[cls][name]; fi != nil {
				return e.evalField(fi)
			}
			return fval{}, nil, false
		}
		if e.pkg != "" {
			q = strings.TrimPrefix(q, e.pkg+".")
		}
		var match string
		for _, p := range e.classPaths {
			if p == q || strings.HasSuffix(p, "."+q) {
				if match != "" {
					return fval{}, nil, false // ambiguous class name: do not guess
				}
				match = p
			}
		}
		if match == "" {
			return fval{}, nil, false
		}
		if fi := e.fields[match][name]; fi != nil {
			return e.evalField(fi)
		}
		return fval{}, nil, false
	}
}

// evalField folds a final field with an initializer.
func (e *extractor) evalField(fi *fieldInfo) (fval, []string, bool) {
	if !fi.final || (fi.value == nil && fi.x == nil) {
		return fval{}, nil, false
	}
	switch fi.state {
	case 2:
		return fi.val, fi.prov, fi.ok
	case 1:
		return fval{}, nil, false // cycle
	}
	fi.state = 1
	var used []string
	x := fi.x
	if x == nil {
		x = e.toFx(fi.value)
	}
	v, ok := fold(x, e.lookupIn(fi.class, nil), &used, 0)
	fi.state = 2
	fi.ok = ok
	if ok {
		fi.val = v
		fi.prov = append([]string{"const " + fi.name + " at " + e.display(fi.line)}, used...)
	}
	return fi.val, fi.prov, ok
}

// toFx converts an expression node into a foldable expression.
func (e *extractor) toFx(n *node) *fx {
	if n == nil {
		return &fx{}
	}
	switch n.kind {
	case "string_literal":
		return &fx{kind: fxStr, s: decodeLiteral(e.text(n))}
	case "character_literal":
		return &fx{kind: fxChar, s: decodeLiteral(e.text(n))}
	case "decimal_integer_literal", "hex_integer_literal", "octal_integer_literal", "binary_integer_literal":
		if v, ok := parseJavaInt(e.text(n)); ok {
			return &fx{kind: fxInt, n: v}
		}
	case "true", "false":
		return &fx{kind: fxBool, s: n.kind}
	case "parenthesized_expression":
		for _, k := range n.kids {
			if k.named && !isComment(k.kind) {
				return e.toFx(k)
			}
		}
	case "binary_expression":
		op := strings.TrimSpace(e.text(n.field("operator")))
		if op == "+" || op == "-" || op == "*" {
			l, r := n.field("left"), n.field("right")
			if l != nil && r != nil {
				return &fx{kind: fxBin, op: op[0], l: e.toFx(l), r: e.toFx(r)}
			}
		}
	case "unary_expression":
		if strings.TrimSpace(e.text(n.field("operator"))) == "-" {
			if o := n.field("operand"); o != nil {
				return &fx{kind: fxNeg, l: e.toFx(o)}
			}
		}
	case "identifier", "field_access", "scoped_identifier":
		if parts, ok := e.chainOf(n); ok {
			return &fx{kind: fxRef, ref: parts}
		}
	}
	return &fx{}
}

// ---- emission pass ---------------------------------------------------------------

func (e *extractor) walkKids(n *node) {
	for _, k := range n.kids {
		e.walk(k)
	}
}

func (e *extractor) walk(n *node) {
	if n == nil {
		return
	}
	if e.depth > maxDepth {
		return
	}
	e.depth++
	defer func() { e.depth-- }()
	if n.err {
		e.errNodes++
	}
	switch {
	case isComment(n.kind), n.kind == "import_declaration", n.kind == "package_declaration":
		return
	case !n.named:
		return
	case n.kind == "string_literal" || n.kind == "character_literal" || numberKinds[n.kind]:
		e.literal(n)
	case classKinds[n.kind]:
		e.walkClass(n)
	case n.kind == "method_declaration" || n.kind == "constructor_declaration" || n.kind == "compact_constructor_declaration":
		e.walkMethod(n)
	case n.kind == "static_initializer":
		e.withFn("", func() { e.walkKids(n) })
	case n.kind == "field_declaration" || n.kind == "constant_declaration":
		e.walkField(n)
	case n.kind == "local_variable_declaration":
		e.walkLocal(n)
	case n.kind == "assignment_expression":
		e.walkAssign(n)
	case n.kind == "update_expression":
		e.walkUpdate(n)
	case n.kind == "method_invocation":
		e.walkCall(n)
	case n.kind == "object_creation_expression":
		e.walkNew(n)
	case n.kind == "explicit_constructor_invocation":
		e.walkExplicit(n)
	case n.kind == "lambda_expression":
		e.walkLambda(n)
	case n.kind == "enhanced_for_statement":
		e.walkForEach(n)
	case n.kind == "catch_clause":
		e.pushScope()
		if p := n.firstKind("catch_formal_parameter"); p != nil {
			e.declare(e.text(p.field("name")), &varInfo{})
		}
		e.walkKids(n)
		e.popScope()
	case n.kind == "resource":
		e.walkKids(n)
		e.declare(e.text(n.field("name")), &varInfo{typ: typeBase(e.text(n.field("type")))})
	case n.kind == "return_statement":
		e.walkReturn(n)
	case scopeKinds[n.kind]:
		e.pushScope()
		e.walkKids(n)
		e.popScope()
	default:
		e.walkKids(n)
	}
}

func (e *extractor) withFn(name string, f func()) {
	savedFn, savedLambda := e.fn, e.inLambda
	e.fn, e.inLambda = name, false
	f()
	e.fn, e.inLambda = savedFn, savedLambda
}

// literal emits a string, character or number literal that is not already
// captured as a call argument or a constant value.
func (e *extractor) literal(n *node) {
	if e.captured[[2]int{n.start, n.end}] {
		return
	}
	src := e.text(n)
	val := src
	if n.kind == "string_literal" || n.kind == "character_literal" {
		val = decodeLiteral(src)
	}
	e.add(observe.KindLiteral, n, "", val, src, nil)
}

// capture marks every literal below n as already reported.
func (e *extractor) capture(n *node) {
	if n == nil {
		return
	}
	if n.kind == "string_literal" || n.kind == "character_literal" || numberKinds[n.kind] {
		k := [2]int{n.start, n.end}
		if !e.captured[k] && e.trace != nil {
			*e.trace = append(*e.trace, k)
		}
		e.captured[k] = true
		return
	}
	for _, k := range n.kids {
		e.capture(k)
	}
}

func (e *extractor) walkClass(n *node) {
	nm := n.field("name")
	if nm == nil {
		e.walkKids(n)
		return
	}
	path := e.classPath()
	if path != "" {
		path += "."
	}
	path += e.text(nm)
	e.collectClass(n, path)
	e.classStack = append(e.classStack, e.text(nm))
	e.withFn("", func() { e.walkKids(n) })
	e.classStack = e.classStack[:len(e.classStack)-1]
}

func (e *extractor) walkAnonymous(body *node) {
	path := e.classPath()
	name := "$" + strconv.Itoa(body.start)
	if path != "" {
		path += "."
	}
	e.collectClass(&node{start: body.start, end: body.end, kids: []*node{body}, fields: []string{"body"}}, path+name)
	e.classStack = append(e.classStack, name)
	e.withFn("", func() { e.walkKids(body) })
	e.classStack = e.classStack[:len(e.classStack)-1]
}

func (e *extractor) walkMethod(n *node) {
	nm := n.field("name")
	e.definition(n)
	e.withFn(e.text(nm), func() {
		e.pushScope()
		if ps := n.field("parameters"); ps != nil {
			e.declareParams(ps)
		}
		e.walkKids(n)
		e.popScope()
	})
}

// declareParams puts the parameters of a method or lambda into scope.
func (e *extractor) declareParams(ps *node) {
	switch ps.kind {
	case "identifier":
		e.declare(e.text(ps), &varInfo{})
		return
	}
	for _, p := range ps.kids {
		switch p.kind {
		case "identifier":
			e.declare(e.text(p), &varInfo{})
		case "formal_parameter":
			e.declare(e.text(p.field("name")), &varInfo{typ: typeBase(e.text(p.field("type")))})
		case "spread_parameter":
			if d := p.firstKind("variable_declarator"); d != nil {
				e.declare(e.text(d.field("name")), &varInfo{})
			}
		}
	}
}

func (e *extractor) walkField(n *node) {
	path := e.classPath()
	_, final := modifierSet(n)
	static, _ := modifierSet(n)
	if n.kind == "constant_declaration" {
		static, final = true, true
	}
	e.withFn("", func() {
		for _, k := range n.kids {
			if k.kind != "variable_declarator" {
				e.walk(k)
				continue
			}
			nm, val := k.field("name"), k.field("value")
			if !final && val != nil {
				e.add(observe.KindAssignment, nm, e.text(nm), observe.AssignField, e.text(k), []observe.Arg{e.classifyKeep(val)})
			}
			if final && val != nil {
				if fi := e.fields[path][e.text(nm)]; fi != nil {
					v, _, ok := e.evalField(fi)
					if ok || static {
						value := ""
						if ok {
							value = v.text()
							e.capture(val)
						}
						e.add(observe.KindConstant, nm, e.text(nm), value, e.text(n), nil)
					}
				}
			}
			if val != nil {
				e.walk(val)
			}
		}
	})
}

func (e *extractor) walkLocal(n *node) {
	_, final := modifierSet(n)
	typ := typeBase(e.text(n.field("type")))
	for _, k := range n.kids {
		if k.kind != "variable_declarator" {
			e.walk(k)
			continue
		}
		nm, val := k.field("name"), k.field("value")
		name := e.text(nm)
		vi := &varInfo{typ: typ}
		if k.firstKind("dimensions") != nil {
			vi.typ = ""
		}
		if val != nil && vi.typ == "" && n.field("type") != nil && e.text(n.field("type")) == "var" && val.kind == "object_creation_expression" {
			vi.typ = typeBase(e.text(val.field("type")))
		}
		isConst := false
		if final && val != nil {
			var used []string
			if v, ok := fold(e.toFx(val), e.lookupIn(e.classPath(), e.scopes), &used, 0); ok {
				vv := v
				vi.cv = &vv
				vi.prov = append([]string{"const " + name + " at " + e.display(e.lineOf(nm))}, used...)
				e.capture(val)
				e.add(observe.KindConstant, nm, name, v.text(), e.text(n), nil)
				isConst = true
			}
		}
		if !isConst && e.fn != "" {
			arg := nullArg()
			if val != nil {
				arg = e.classifyKeep(val)
			}
			e.add(observe.KindAssignment, nm, name, observe.AssignDeclare, e.text(k), []observe.Arg{arg})
		}
		if val != nil {
			e.walk(val)
		}
		e.declare(name, vi)
	}
}

func (e *extractor) walkForEach(n *node) {
	e.pushScope()
	e.walk(n.field("value"))
	if nm := n.field("name"); nm != nil && e.fn != "" {
		e.add(observe.KindAssignment, nm, e.text(nm), observe.AssignDeclare, e.text(nm), []observe.Arg{opaqueArg()})
	}
	e.declare(e.text(n.field("name")), &varInfo{typ: typeBase(e.text(n.field("type")))})
	for _, k := range n.kids {
		if k != n.field("value") {
			e.walk(k)
		}
	}
	e.popScope()
}

func (e *extractor) walkLambda(n *node) {
	e.pushScope()
	if ps := n.field("parameters"); ps != nil {
		e.declareParams(ps)
	}
	saved := e.inLambda
	e.inLambda = true
	body := n.field("body")
	if body != nil && isBoolOrNull(body) {
		e.add(observe.KindLiteral, body, "", e.text(body), e.text(n), nil)
	} else {
		e.walk(body)
	}
	e.inLambda = saved
	e.popScope()
}

func isBoolOrNull(n *node) bool {
	return n.kind == "true" || n.kind == "false" || n.kind == "null_literal"
}

// walkReturn reports `return true;`-style literals inside lambda bodies, the
// only place a boolean or null literal is observed on its own.
func (e *extractor) walkReturn(n *node) {
	if e.inLambda {
		for _, k := range n.kids {
			if k.named && isBoolOrNull(k) {
				e.add(observe.KindLiteral, k, "", e.text(k), e.text(n), nil)
			}
		}
	}
	e.walkKids(n)
}

// ---- calls ---------------------------------------------------------------------------

func (e *extractor) walkCall(n *node) {
	name, obj, argn := n.field("name"), n.field("object"), n.field("arguments")
	if name == nil {
		e.walkKids(n)
		return
	}
	sym := e.callSymbol(obj, e.text(name))
	args := e.classifyArgs(argn)
	e.add(observe.KindCall, name, sym, "", e.text(n), args)
	e.walk(obj)
	if argn != nil {
		for _, k := range argn.kids {
			e.walk(k)
		}
	}
}

// callSymbol qualifies a call through imports and declared variable types.
func (e *extractor) callSymbol(obj *node, method string) string {
	if obj == nil {
		return e.imp.symbolFor(nil, method, "")
	}
	switch obj.kind {
	case "identifier", "field_access", "scoped_identifier", "this", "super":
		parts, ok := e.chainOf(obj)
		if !ok {
			return method
		}
		if parts[0] == "this" {
			if len(parts) == 1 {
				return "this." + method
			}
			if t := e.fieldType(parts[1]); t != "" && len(parts) == 2 {
				return e.imp.qualify(t) + "." + method
			}
			return strings.Join(parts, ".") + "." + method
		}
		if parts[0] == "super" {
			return strings.Join(parts, ".") + "." + method
		}
		if t, found := e.varType(parts[0]); found {
			if t == "" {
				return strings.Join(parts, ".") + "." + method
			}
			return e.imp.symbolFor(parts, method, t)
		}
		return e.imp.symbolFor(parts, method, "")
	case "method_invocation":
		nm := obj.field("name")
		if nm == nil {
			return method
		}
		// Only a local method (or this.method) has a return type proved by
		// this class's declaration. Other receivers may dispatch elsewhere.
		if recv := obj.field("object"); recv == nil || recv.kind == "this" {
			if typ := e.methodReturns[e.classPath()][e.text(nm)]; typ != "" {
				return e.imp.qualify(typ) + "." + method
			}
		}
		return e.callSymbol(obj.field("object"), e.text(nm)) + "()." + method
	case "object_creation_expression":
		if t := typeBase(e.text(obj.field("type"))); t != "" {
			return e.imp.qualify(t) + "." + method
		}
	case "cast_expression":
		if t := typeBase(e.text(obj.field("type"))); t != "" {
			return e.imp.qualify(t) + "." + method
		}
	case "parenthesized_expression":
		for _, k := range obj.kids {
			if k.named && !isComment(k.kind) {
				return e.callSymbol(k, method)
			}
		}
	case "string_literal":
		return "java.lang.String." + method
	}
	return method
}

// varType finds the declared type of a variable: locals first, then fields of
// the enclosing classes. found reports whether the name is a known variable.
func (e *extractor) varType(name string) (typ string, found bool) {
	for i := len(e.scopes) - 1; i >= 0; i-- {
		if v, ok := e.scopes[i][name]; ok {
			return v.typ, true
		}
	}
	if t := e.fieldType(name); t != "" {
		return t, true
	}
	for p := e.classPath(); ; p = parentPath(p) {
		if fi := e.fields[p][name]; fi != nil {
			return fi.typ, true
		}
		if p == "" {
			break
		}
	}
	return "", false
}

func (e *extractor) fieldType(name string) string {
	for p := e.classPath(); ; p = parentPath(p) {
		if fi := e.fields[p][name]; fi != nil {
			return fi.typ
		}
		if p == "" {
			break
		}
	}
	return ""
}

func (e *extractor) walkNew(n *node) {
	typ := n.field("type")
	argn := n.field("arguments")
	sym := e.imp.qualify(typeBase(e.text(typ)))
	if sym == "" {
		sym = e.nameText(typ)
	}
	raw := e.text(n)
	if argn != nil && argn.end <= len(e.src) && n.start <= argn.end {
		raw = string(e.src[n.start:argn.end])
	}
	args := e.classifyArgs(argn)
	e.add(observe.KindCall, n, sym, "", raw, args)
	if argn != nil {
		for _, k := range argn.kids {
			e.walk(k)
		}
	}
	for _, k := range n.kids {
		switch k.kind {
		case "class_body":
			e.walkAnonymous(k)
		case "type_arguments", "arguments", "argument_list":
		default:
			if k != typ && k != argn {
				e.walk(k)
			}
		}
	}
}

func (e *extractor) walkExplicit(n *node) {
	argn := n.field("arguments")
	sym := "super"
	if c := n.field("constructor"); c != nil {
		sym = e.text(c)
	}
	e.add(observe.KindCall, n, sym, "", e.text(n), e.classifyArgs(argn))
	if argn != nil {
		for _, k := range argn.kids {
			e.walk(k)
		}
	}
}

// classifyArgs turns an argument_list into observe arguments in order and
// marks literals it consumed as captured.
func (e *extractor) classifyArgs(argn *node) []observe.Arg {
	if argn == nil {
		return nil
	}
	var out []observe.Arg
	for _, k := range argn.kids {
		if !k.named || isComment(k.kind) {
			continue
		}
		out = append(out, e.classify(k))
	}
	return out
}

func (e *extractor) classify(n *node) observe.Arg {
	switch {
	case n.err:
		return observe.Arg{Kind: observe.ArgUnknown, Value: observe.ClipRaw(e.text(n))}
	case n.kind == "string_literal" || n.kind == "character_literal":
		e.capture(n)
		return observe.Arg{Kind: observe.ArgLiteral, Value: observe.Sanitize(decodeLiteral(e.text(n))), LitType: observe.LitString}
	case numberKinds[n.kind]:
		e.capture(n)
		return observe.Arg{Kind: observe.ArgLiteral, Value: e.text(n), LitType: observe.LitNumber}
	case n.kind == "true" || n.kind == "false":
		return observe.Arg{Kind: observe.ArgLiteral, Value: n.kind, LitType: observe.LitBool}
	case n.kind == "null_literal":
		return observe.Arg{Kind: observe.ArgLiteral, Value: "null", LitType: observe.LitNull}
	case n.kind == "parenthesized_expression":
		for _, k := range n.kids {
			if k.named && !isComment(k.kind) {
				return e.classify(k)
			}
		}
	case n.kind == "unary_expression" && strings.TrimSpace(e.text(n.field("operator"))) == "-":
		if o := n.field("operand"); o != nil && numberKinds[o.kind] {
			e.capture(o)
			return observe.Arg{Kind: observe.ArgLiteral, Value: "-" + e.text(o), LitType: observe.LitNumber}
		}
	case n.kind == "identifier" || n.kind == "field_access" || n.kind == "scoped_identifier" || n.kind == "this":
		if parts, ok := e.chainOf(n); ok {
			a := observe.Arg{Kind: observe.ArgIdentifier, Value: observe.Sanitize(strings.Join(parts, "."))}
			if v, prov, ok := e.lookupIn(e.classPath(), e.scopes)(parts); ok {
				setResolved(&a, v, prov)
			}
			return a
		}
	}
	a := observe.Arg{Kind: observe.ArgExpression, Value: observe.ClipRaw(e.text(n))}
	if n.kind == "binary_expression" || n.kind == "unary_expression" {
		var used []string
		if v, ok := fold(e.toFx(n), e.lookupIn(e.classPath(), e.scopes), &used, 0); ok {
			if len(used) == 0 {
				used = []string{"literal expression"}
			}
			setResolved(&a, v, used)
			e.capture(n)
		}
	}
	return a
}

// setResolved records a folded value on an argument. The model uses an empty
// Resolved for "nothing folded", so a value that folds to the empty string
// cannot be expressed and the argument stays unresolved.
func setResolved(a *observe.Arg, v fval, prov []string) {
	if v.text() == "" {
		return
	}
	a.Resolved = observe.Sanitize(v.text())
	a.Provenance = observe.Sanitize(strings.Join(prov, "; "))
}

// classifyKeep builds the argument for a node like classify does, but leaves
// the literals below it uncaptured: an assignment describes its right-hand
// side without taking the literals away from the literal observations.
func (e *extractor) classifyKeep(n *node) observe.Arg {
	var added [][2]int
	saved := e.trace
	e.trace = &added
	a := e.classify(n)
	e.trace = saved
	for _, k := range added {
		delete(e.captured, k)
	}
	return a
}

// definition reports a method or constructor definition: bare name, class
// and parameters in order. Function carries the method's own name, as the
// calls inside its body do.
func (e *extractor) definition(n *node) {
	nm := n.field("name")
	if nm == nil {
		return
	}
	name := e.text(nm)
	var params []string
	var args []observe.Arg
	if ps := n.field("parameters"); ps != nil {
		for _, p := range ps.kids {
			switch p.kind {
			case "formal_parameter":
				params = append(params, e.text(p.field("name")))
			case "spread_parameter":
				if d := p.firstKind("variable_declarator"); d != nil {
					params = append(params, "..."+e.text(d.field("name")))
				}
			}
		}
	}
	for _, p := range params {
		args = append(args, observe.Arg{Kind: observe.ArgIdentifier, Value: observe.Sanitize(p)})
	}
	saved := e.fn
	e.fn = name
	e.addAt(observe.KindDefinition, nm.start, name, "method", "def "+name+"("+strings.Join(params, ", ")+")", args)
	e.fn = saved
}

func nullArg() observe.Arg {
	return observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitNull, Value: "null"}
}

func opaqueArg() observe.Arg { return observe.Arg{Kind: observe.ArgUnknown, Value: "?"} }

// walkAssign reports an assignment to a simple name or to this.name as an
// assignment observation and walks the expression. A compound assignment
// changes the value in a way that is not read.
func (e *extractor) walkAssign(n *node) {
	l, r := n.field("left"), n.field("right")
	if l != nil && r != nil && e.fn != "" {
		name, how := "", ""
		switch l.kind {
		case "identifier":
			name = e.text(l)
		case "field_access":
			if parts, ok := e.chainOf(l); ok && len(parts) == 2 && parts[0] == "this" {
				name, how = parts[1], observe.AssignThis
			}
		}
		if name != "" {
			arg := opaqueArg()
			if strings.TrimSpace(e.text(n.field("operator"))) == "=" {
				arg = e.classifyKeep(r)
			}
			e.add(observe.KindAssignment, l, name, how, e.text(n), []observe.Arg{arg})
		}
	}
	e.walkKids(n)
}

// walkUpdate reports x++ and x-- as an assignment of an unread value.
func (e *extractor) walkUpdate(n *node) {
	for _, k := range n.kids {
		if k.kind == "identifier" && e.fn != "" {
			e.add(observe.KindAssignment, k, e.text(k), "", e.text(n), []observe.Arg{opaqueArg()})
		}
	}
	e.walkKids(n)
}
