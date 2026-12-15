package java

// fallback.go: the tokenizer fallback of the Java reader.
//
// Provenance: the lexer follows the stage-02 spike C tokenizer
// (the stage 02 parser spike, c-tokenizer/lex.go (removed), Java paths only:
// comments, strings, text blocks, character literals, numbers), copied here
// and rewritten for Java and for this package's needs. The structure pass and
// the extraction below are new: they share the import table, the constant
// table, the folding code and the symbol rules with the tree extractor
// (extract.go), so both paths report the same facts. The tokenizer is less
// precise than a parse (no types, no real scoping; lambdas with block bodies
// are not inspected for literal results) and its results are always flagged
// as partial. It is used when the tree-sitter grammar is not linked (default
// build), when a parse fails or times out, and for files above the parse size
// cap.

import (
	"strconv"
	"strings"

	"encrypinv/internal/core/observe"
)

type tok struct {
	kind   byte // 'i' ident, 'n' number, 's' string, 'c' char, 'p' punct
	sb, eb int
}

func isIDStart(b byte) bool {
	return b == '_' || b == '$' || b >= 0x80 || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
func isIDChar(b byte) bool { return isIDStart(b) || (b >= '0' && b <= '9') }
func isDigit(b byte) bool  { return b >= '0' && b <= '9' }

// lexJava splits Java source into tokens. Comments and white space are
// dropped. It never panics and always terminates.
func lexJava(src []byte) []tok {
	var toks []tok
	n := len(src)
	at := func(i int) byte {
		if i >= 0 && i < n {
			return src[i]
		}
		return 0
	}
	has3 := func(i int) bool { return at(i) == '"' && at(i+1) == '"' && at(i+2) == '"' }
	for i := 0; i < n; {
		b := src[i]
		switch {
		case b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == 0x0b:
			i++
		case b == '/' && at(i+1) == '/':
			for i < n && src[i] != '\n' && src[i] != '\r' {
				i++
			}
		case b == '/' && at(i+1) == '*':
			i += 2
			for i < n && !(src[i] == '*' && at(i+1) == '/') {
				i++
			}
			i += 2
			if i > n {
				i = n
			}
		case b == '"':
			s := i
			if has3(i) {
				i += 3
				for i < n {
					if src[i] == '\\' {
						i += 2
						continue
					}
					if has3(i) {
						i += 3
						break
					}
					i++
				}
			} else {
				i++
				for i < n {
					c := src[i]
					if c == '\\' {
						i += 2
						continue
					}
					if c == '"' {
						i++
						break
					}
					if c == '\n' || c == '\r' {
						break
					}
					i++
				}
			}
			if i > n {
				i = n
			}
			toks = append(toks, tok{'s', s, i})
		case b == '\'':
			s := i
			i++
			for i < n && i-s < 12 {
				c := src[i]
				if c == '\\' {
					i += 2
					continue
				}
				if c == '\'' {
					i++
					break
				}
				if c == '\n' || c == '\r' {
					break
				}
				i++
			}
			if i > n {
				i = n
			}
			toks = append(toks, tok{'c', s, i})
		case isIDStart(b):
			s := i
			for i < n && isIDChar(src[i]) {
				i++
			}
			toks = append(toks, tok{'i', s, i})
		case isDigit(b) || (b == '.' && isDigit(at(i+1))):
			s := i
			i++
			for i < n {
				c := src[i]
				switch {
				case isIDChar(c):
					if (c == 'e' || c == 'E' || c == 'p' || c == 'P') && (at(i+1) == '+' || at(i+1) == '-') {
						hex := at(s) == '0' && (at(s+1) == 'x' || at(s+1) == 'X')
						if !hex || c == 'p' || c == 'P' {
							i += 2
							continue
						}
					}
					i++
				case c == '.' && isDigit(at(i+1)):
					i++
				default:
					goto numDone
				}
			}
		numDone:
			toks = append(toks, tok{'n', s, i})
		default:
			n2 := 1
			if (b == '-' && at(i+1) == '>') || (b == ':' && at(i+1) == ':') {
				n2 = 2
			}
			toks = append(toks, tok{'p', i, i + n2})
			i += n2
		}
	}
	return toks
}

// frame is the variable scope of one method, lambda or class body. The
// fallback does not model block scoping inside a method.
type frame struct {
	vars   map[string]*varInfo
	parent *frame
}

func newFrame(parent *frame) *frame { return &frame{vars: map[string]*varInfo{}, parent: parent} }

func (f *frame) chain() []map[string]*varInfo {
	var rev []map[string]*varInfo
	for x := f; x != nil; x = x.parent {
		rev = append(rev, x.vars)
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

type fbState struct {
	fn          string
	cls         string
	cname       string
	inClass     bool
	inInterface bool
	fr          *frame
}

type fbPending struct {
	name       tok
	nameIdx    int
	declLo     int
	declHi     int
	x          *fx
	st         fbState
	field      *fieldInfo
	static     bool
	valLo, hi  int
	isLocalVar *varInfo
}

// fbDef is a method definition seen by the structure pass.
type fbDef struct {
	nameIdx int
	name    string
	params  []string
	// cls and ret are the declaring class and the written return type ("" when
	// it cannot be read), for calls on the result of a same-class method.
	cls, ret string
}

// fbAssign is a local declaration with an initializer, reported as an
// assignment observation.
type fbAssign struct {
	nameIdx, valLo, valHi int
	// how is the Value of the observation (observe.Assign...). valLo is -1 for
	// a declaration without a value.
	how string
}

type fb struct {
	*extractor
	defs    []fbDef
	assigns []fbAssign
	toks    []tok
	mate    []int
	fnAt    []string
	clsAt   []string
	frAt    []*frame
	stmtAt  []int // statement start index for class-level tokens, -1 otherwise
	claimed []bool
	isDecl  map[int]bool
	// declared are the name tokens of declarations, so the reassignment pass
	// does not report them again.
	declared map[int]bool
	pending  []fbPending
	anon     int
}

// fallbackExtract reads one file with the tokenizer.
func fallbackExtract(f observe.File, src []byte, base int) []observe.Observation {
	e := newExtractor(f, src, base)
	b := &fb{extractor: e, isDecl: map[int]bool{}, declared: map[int]bool{}}
	b.toks = lexJava(src)
	n := len(b.toks)
	b.mate = make([]int, n)
	b.fnAt = make([]string, n)
	b.clsAt = make([]string, n)
	b.frAt = make([]*frame, n)
	b.stmtAt = make([]int, n)
	b.claimed = make([]bool, n)
	for i := range b.mate {
		b.mate[i] = -1
		b.stmtAt[i] = -1
	}
	b.matchBrackets()
	root := fbState{inClass: true, fr: newFrame(nil)}
	b.scan(0, n, root, false, 0)
	b.finishPending()
	b.emitAll()
	b.resolveReturnCalls()
	return e.obs
}

var fbModifiers = map[string]bool{"public": true, "private": true, "protected": true, "static": true, "final": true,
	"synchronized": true, "abstract": true, "native": true, "default": true, "strictfp": true}

// returnType reads the type written before a method name; "" for void,
// primitives, arrays and constructors.
func (b *fb) returnType(nameIdx int) string {
	k := nameIdx - 1
	if b.is(k, ">") {
		if g := b.genericStart(k); g > 0 {
			k = g - 1
		}
	}
	if !b.isIdent(k) || fbModifiers[b.text(k)] {
		return ""
	}
	j, _ := b.chainBack(k)
	var s strings.Builder
	for i := j; i <= k; i++ {
		s.WriteString(b.text(i))
	}
	return typeBase(s.String())
}

// resolveReturnCalls rewrites factory().m to Type.m when factory is a method
// of the same class with one declared return type, as the tree parser does. It
// runs after all definitions are known: a call may precede its method.
func (b *fb) resolveReturnCalls() {
	returns := map[string]string{}
	for _, d := range b.defs {
		key := d.cls + "\x00" + d.name
		if old, seen := returns[key]; seen && old != d.ret {
			returns[key] = ""
		} else if !seen {
			returns[key] = d.ret
		}
	}
	for i := range b.obs {
		o := &b.obs[i]
		if o.Kind != observe.KindCall {
			continue
		}
		m, rest, ok := strings.Cut(strings.TrimPrefix(o.Symbol, "this."), "().")
		if !ok || strings.ContainsAny(m, ".()") {
			continue
		}
		if typ := returns[o.Class+"\x00"+m]; typ != "" {
			o.Symbol = b.imp.qualify(typ) + "." + rest
		}
	}
}

func (b *fb) text(i int) string {
	if i < 0 || i >= len(b.toks) {
		return ""
	}
	t := b.toks[i]
	if t.sb < 0 || t.eb > len(b.src) || t.sb > t.eb {
		return ""
	}
	return string(b.src[t.sb:t.eb])
}

func (b *fb) is(i int, s string) bool {
	return i >= 0 && i < len(b.toks) && b.toks[i].kind == 'p' && b.text(i) == s
}
func (b *fb) isIdent(i int) bool { return i >= 0 && i < len(b.toks) && b.toks[i].kind == 'i' }
func (b *fb) isWord(i int, w string) bool {
	return b.isIdent(i) && b.text(i) == w
}

func (b *fb) matchBrackets() {
	var stack []int
	for i, t := range b.toks {
		if t.kind != 'p' || t.eb-t.sb != 1 {
			continue
		}
		switch b.src[t.sb] {
		case '(', '[', '{':
			stack = append(stack, i)
		case ')', ']', '}':
			want := map[byte]byte{')': '(', ']': '[', '}': '{'}[b.src[t.sb]]
			for k := len(stack) - 1; k >= 0; k-- {
				if b.src[b.toks[stack[k]].sb] == want {
					b.mate[stack[k]] = i
					b.mate[i] = stack[k]
					stack = stack[:k]
					break
				}
			}
		}
	}
}

var javaModifiers = map[string]bool{
	"public": true, "private": true, "protected": true, "static": true, "final": true,
	"abstract": true, "transient": true, "volatile": true, "synchronized": true,
	"native": true, "strictfp": true, "default": true, "sealed": true,
}

var notTypeWords = map[string]bool{
	"return": true, "throw": true, "new": true, "else": true, "case": true, "yield": true,
	"break": true, "continue": true, "assert": true, "import": true, "package": true,
	"goto": true, "do": true, "instanceof": true, "extends": true, "implements": true,
	"throws": true, "class": true, "interface": true, "enum": true, "if": true, "for": true,
	"while": true, "switch": true, "try": true, "catch": true, "finally": true,
}

var notCallWords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "synchronized": true,
	"return": true, "throw": true, "new": true, "try": true, "assert": true, "else": true,
	"do": true, "case": true, "instanceof": true, "yield": true, "default": true,
	"extends": true, "implements": true, "throws": true,
}

// genericEnd returns the index of the '>' closing the '<' at i, or -1 when
// the tokens in between cannot be a type argument list.
func (b *fb) genericEnd(i int) int {
	depth := 0
	for k := i; k < len(b.toks) && k-i < 60; k++ {
		switch {
		case b.is(k, "<"):
			depth++
		case b.is(k, ">"):
			depth--
			if depth == 0 {
				return k
			}
		case b.toks[k].kind == 'i', b.is(k, "."), b.is(k, ","), b.is(k, "?"), b.is(k, "["), b.is(k, "]"), b.is(k, "&"):
		default:
			return -1
		}
	}
	return -1
}

// genericStart is the reverse of genericEnd: the '<' matching the '>' at gt.
func (b *fb) genericStart(gt int) int {
	depth := 0
	for k := gt; k >= 0 && gt-k < 60; k-- {
		switch {
		case b.is(k, ">"):
			depth++
		case b.is(k, "<"):
			depth--
			if depth == 0 {
				return k
			}
		case b.toks[k].kind == 'i', b.is(k, "."), b.is(k, ","), b.is(k, "?"), b.is(k, "["), b.is(k, "]"), b.is(k, "&"):
		default:
			return -1
		}
	}
	return -1
}

type declHead struct {
	final, static bool
	typeLo        int
	typeHi        int
	nameIdx       int
	array         bool
}

// parseDeclHead recognises "[annotations] [modifiers] Type name" at the start
// of [lo,hi) and stops before whatever follows the name.
func (b *fb) parseDeclHead(lo, hi int) (declHead, bool) {
	var d declHead
	i := lo
	for i < hi {
		if b.is(i, "@") && b.isIdent(i+1) && !b.isWord(i+1, "interface") {
			i += 2
			for b.is(i, ".") && b.isIdent(i+1) {
				i += 2
			}
			if b.is(i, "(") && b.mate[i] > i {
				i = b.mate[i] + 1
			}
			continue
		}
		if b.isIdent(i) && javaModifiers[b.text(i)] {
			switch b.text(i) {
			case "final":
				d.final = true
			case "static":
				d.static = true
			}
			i++
			continue
		}
		break
	}
	if i >= hi || !b.isIdent(i) || notTypeWords[b.text(i)] {
		return d, false
	}
	d.typeLo = i
	i++
	for {
		for b.is(i, ".") && b.isIdent(i+1) {
			i += 2
		}
		if b.is(i, "<") {
			j := b.genericEnd(i)
			if j < 0 {
				return d, false
			}
			i = j + 1
			if b.is(i, ".") && b.isIdent(i+1) {
				continue
			}
		}
		break
	}
	for b.is(i, "[") && b.is(i+1, "]") {
		i += 2
		d.array = true
	}
	d.typeHi = i
	if i >= hi || !b.isIdent(i) || notTypeWords[b.text(i)] {
		return d, false
	}
	d.nameIdx = i
	i++
	if i < hi && !(b.is(i, "=") || b.is(i, ",") || b.is(i, ";") || b.is(i, ")") || b.is(i, ":") || b.is(i, "[")) {
		return d, false
	}
	return d, true
}

func (b *fb) typeText(lo, hi int) string {
	var sb strings.Builder
	for i := lo; i < hi; i++ {
		sb.WriteString(b.text(i))
	}
	return sb.String()
}

// scan walks tokens [lo,hi) at one nesting level, recording per token the
// enclosing function, class and variable frame, and collecting declarations.
// expr is true inside parentheses, where ';' does not end a statement.
func (b *fb) scan(lo, hi int, st fbState, expr bool, outer int) {
	stmt := lo
	i := lo
	for i < hi {
		b.fnAt[i], b.clsAt[i], b.frAt[i] = st.fn, st.cls, st.fr
		if st.inClass {
			if expr {
				b.stmtAt[i] = outer
			} else {
				b.stmtAt[i] = stmt
			}
		}
		t := b.toks[i]
		if t.kind != 'p' {
			i++
			continue
		}
		switch b.text(i) {
		case "(":
			if m := b.mate[i]; m > i && m < hi {
				b.fnAt[m], b.clsAt[m], b.frAt[m] = st.fn, st.cls, st.fr
				b.scan(i+1, m, st, true, outerOf(expr, outer, stmt))
				i = m + 1
				continue
			}
		case "{":
			if m := b.mate[i]; m > i && m < hi {
				kind, ns := b.blockKind(stmt, i, st)
				b.fnAt[m], b.clsAt[m], b.frAt[m] = st.fn, st.cls, st.fr
				b.scan(i+1, m, ns, false, 0)
				i = m + 1
				if kind != blkLambda && kind != blkAnon && kind != blkArrayInit {
					stmt = i
				}
				continue
			}
		case ";":
			if !expr {
				b.analyze(stmt, i, st)
				stmt = i + 1
			}
		case ",":
			if expr {
				stmt = i + 1
			}
		case "}":
			stmt = i + 1
		}
		i++
	}
	if !expr && stmt < hi {
		b.analyze(stmt, hi, st)
	}
}

// outerOf is the statement start that tokens inside parentheses belong to.
func outerOf(expr bool, outer, stmt int) int {
	if expr {
		return outer
	}
	return stmt
}

type blkKind int

const (
	blkOther blkKind = iota
	blkClass
	blkMethod
	blkStatic
	blkLambda
	blkAnon
	blkArrayInit
)

func (b *fb) blockKind(stmt, i int, st fbState) (blkKind, fbState) {
	// class-like declaration in the header
	for k := stmt; k < i; k++ {
		if b.toks[k].kind != 'i' {
			if b.is(k, "(") && b.mate[k] > k {
				k = b.mate[k]
			}
			continue
		}
		w := b.text(k)
		isRecord := w == "record" && b.isIdent(k+1) && (b.is(k+2, "(") || b.is(k+2, "<"))
		if (w == "class" || w == "interface" || w == "enum" || isRecord) && b.isIdent(k+1) && !b.is(k-1, ".") {
			name := b.text(k + 1)
			cls := name
			if st.cls != "" {
				cls = st.cls + "." + name
			}
			b.classPaths = append(b.classPaths, cls)
			return blkClass, fbState{cls: cls, cname: name, inClass: true, inInterface: w == "interface", fr: newFrame(st.fr)}
		}
	}
	prev := i - 1
	if prev >= stmt && b.is(prev, "->") {
		return blkLambda, fbState{fn: st.fn, cls: st.cls, cname: st.cname, fr: newFrame(st.fr)}
	}
	// method, constructor or anonymous class: header ends in ")" possibly
	// followed by a throws clause
	cl := -1
	if prev >= stmt && b.is(prev, ")") {
		cl = prev
	} else {
		for k := i - 1; k >= stmt; k-- {
			if b.isWord(k, "throws") {
				for m := k - 1; m >= stmt; m-- {
					if b.is(m, ")") {
						cl = m
						break
					}
				}
				break
			}
		}
	}
	if cl >= 0 && b.mate[cl] >= 0 {
		open := b.mate[cl]
		nameIdx := open - 1
		if b.is(nameIdx, ">") {
			if g := b.genericStart(nameIdx); g > 0 {
				nameIdx = g - 1
			}
		}
		if b.isIdent(nameIdx) && !notCallWords[b.text(nameIdx)] {
			// anonymous class: "new X(...) {"
			j := nameIdx
			for j-2 >= stmt && b.is(j-1, ".") && b.isIdent(j-2) {
				j -= 2
			}
			if b.isWord(j-1, "new") {
				b.anon++
				name := "$" + strconv.Itoa(b.toks[i].sb)
				cls := name
				if st.cls != "" {
					cls = st.cls + "." + name
				}
				b.classPaths = append(b.classPaths, cls)
				return blkAnon, fbState{cls: cls, cname: name, inClass: true, fr: newFrame(st.fr)}
			}
			if st.inClass {
				name := b.text(nameIdx)
				b.isDecl[open] = true
				fr := newFrame(st.fr)
				params := b.declareParams(open, cl, fr, st)
				b.defs = append(b.defs, fbDef{nameIdx: nameIdx, name: name, params: params, cls: st.cls, ret: b.returnType(nameIdx)})
				return blkMethod, fbState{fn: name, cls: st.cls, cname: st.cname, fr: fr}
			}
		}
		return blkOther, fbState{fn: st.fn, cls: st.cls, cname: st.cname, fr: newFrame(st.fr)}
	}
	if st.inClass {
		// static initializer: only modifiers in the header
		onlyMods := i > stmt
		for k := stmt; k < i; k++ {
			if !(b.isIdent(k) && javaModifiers[b.text(k)]) {
				onlyMods = false
				break
			}
		}
		if onlyMods {
			return blkStatic, fbState{cls: st.cls, cname: st.cname, fr: newFrame(st.fr)}
		}
		// compact record constructor: [modifiers] Name {
		if i-1 >= stmt && b.isIdent(i-1) && b.text(i-1) == st.cname && st.cname != "" {
			return blkMethod, fbState{fn: st.cname, cls: st.cls, cname: st.cname, fr: newFrame(st.fr)}
		}
	}
	// array initializer
	if prev >= stmt && (b.is(prev, "=") || b.is(prev, "]") || b.is(prev, ",") || b.is(prev, "{")) {
		return blkArrayInit, st
	}
	return blkOther, fbState{fn: st.fn, cls: st.cls, cname: st.cname, fr: newFrame(st.fr)}
}

// declareParams records "Type name" pairs of a parameter list.
func (b *fb) declareParams(open, cl int, fr *frame, st fbState) []string {
	var names []string
	lo := open + 1
	for k := open + 1; k <= cl; k++ {
		if k < cl && b.mate[k] > k && (b.is(k, "(") || b.is(k, "[") || b.is(k, "{")) {
			k = b.mate[k]
			continue
		}
		if k == cl || b.is(k, ",") {
			if d, ok := b.parseDeclHead(lo, k); ok {
				typ := ""
				if !d.array {
					typ = typeBase(b.typeText(d.typeLo, d.typeHi))
				}
				fr.vars[b.text(d.nameIdx)] = &varInfo{typ: typ}
				pname := b.text(d.nameIdx)
				if b.is(d.typeHi-1, ".") && b.is(d.typeHi-2, ".") && b.is(d.typeHi-3, ".") {
					pname = "..." + pname
				}
				names = append(names, pname)
			}
			lo = k + 1
		}
	}
	return names
}

// analyze looks at one statement [lo,hi) for a field or local declaration.
func (b *fb) analyze(lo, hi int, st fbState) {
	if lo >= hi {
		return
	}
	if b.isWord(lo, "import") {
		b.collectImport(lo, hi)
		return
	}
	if b.isWord(lo, "package") {
		var parts []string
		for k := lo + 1; k < hi; k++ {
			if b.isIdent(k) {
				parts = append(parts, b.text(k))
			}
		}
		b.pkg = strings.Join(parts, ".")
		return
	}
	d, ok := b.parseDeclHead(lo, hi)
	if !ok {
		return
	}
	for {
		nameIdx := d.nameIdx
		i := nameIdx + 1
		arr := d.array
		for b.is(i, "[") && b.is(i+1, "]") {
			i += 2
			arr = true
		}
		valLo, valHi := -1, hi
		if b.is(i, "=") {
			valLo = i + 1
			valHi = b.declEnd(valLo, hi)
		}
		typ := ""
		if !arr {
			typ = typeBase(b.typeText(d.typeLo, d.typeHi))
		}
		if typ == "" && b.text(d.typeLo) == "var" && valLo >= 0 && b.isWord(valLo, "new") {
			// var x = new T(...)
			k := valLo + 1
			j := k
			for b.isIdent(j) {
				j++
				if b.is(j, ".") && b.isIdent(j+1) {
					j++
					continue
				}
				break
			}
			if j > k && (b.is(j, "(") || b.is(j, "<")) {
				typ = typeBase(b.typeText(k, j))
			}
		}
		name := b.text(nameIdx)
		var x *fx
		if valLo >= 0 && valLo < valHi {
			x = b.parseFx(valLo, valHi)
		}
		line := b.lineAtTok(nameIdx)
		if st.inClass {
			if st.inInterface {
				d.final = true
				d.static = true
			}
			fi := &fieldInfo{name: name, typ: typ, class: st.cls, final: d.final, static: d.static, x: x, line: line}
			b.addField(fi)
			b.declared[nameIdx] = true
			if !d.final && x != nil && valLo < valHi {
				b.assigns = append(b.assigns, fbAssign{nameIdx: nameIdx, valLo: valLo, valHi: valHi, how: observe.AssignField})
			}
			if d.final && x != nil {
				b.pending = append(b.pending, fbPending{nameIdx: nameIdx, declLo: lo, declHi: hi, valLo: valLo, hi: valHi, st: st, field: fi, static: d.static})
			}
		} else {
			vi := &varInfo{typ: typ, name: name, line: line, cls: st.cls}
			b.declared[nameIdx] = true
			if st.fn != "" && !(d.final && x != nil) {
				a := fbAssign{nameIdx: nameIdx, valLo: valLo, valHi: valHi, how: observe.AssignDeclare}
				if valLo >= valHi {
					a.valLo = -1
				}
				b.assigns = append(b.assigns, a)
			}
			if d.final && x != nil {
				vi.x = x
				b.pending = append(b.pending, fbPending{nameIdx: nameIdx, declLo: lo, declHi: hi, valLo: valLo, hi: valHi, st: st, isLocalVar: vi})
			}
			st.fr.vars[name] = vi
		}
		// next declarator: "," ident [dims] [= ...]
		if valHi < hi && b.is(valHi, ",") && b.isIdent(valHi+1) {
			d.nameIdx = valHi + 1
			continue
		}
		return
	}
}

// declEnd finds the end of an initializer: the next top-level comma that
// starts another declarator, or hi.
func (b *fb) declEnd(lo, hi int) int {
	for k := lo; k < hi; k++ {
		if (b.is(k, "(") || b.is(k, "[") || b.is(k, "{")) && b.mate[k] > k {
			k = b.mate[k]
			continue
		}
		if b.is(k, ",") && b.isIdent(k+1) && (b.is(k+2, "=") || b.is(k+2, ",") || k+2 >= hi) {
			return k
		}
	}
	return hi
}

func (b *fb) lineAtTok(i int) int {
	l, _ := b.li.Position(b.toks[i].sb + b.base)
	return l
}

func (b *fb) collectImport(lo, hi int) {
	i := lo + 1
	static := false
	if b.isWord(i, "static") {
		static = true
		i++
	}
	var parts []string
	wild := false
	for ; i < hi; i++ {
		switch {
		case b.isIdent(i):
			parts = append(parts, b.text(i))
		case b.is(i, "*"):
			wild = true
		}
	}
	if len(parts) == 0 {
		return
	}
	p := strings.Join(parts, ".")
	b.imp.add(p, static, wild)
	sym := p
	if wild {
		sym += ".*"
	}
	b.fn = ""
	b.addAt(observe.KindImport, b.toks[lo].sb, sym, "", string(b.src[b.toks[lo].sb:b.toks[hi-1].eb]), nil)
}

// ---- expression parsing for folding -----------------------------------------------------

type fxParser struct {
	b      *fb
	i, hi  int
	failed bool
}

// parseFx builds a foldable expression from tokens [lo,hi). Anything it does
// not understand, or does not consume completely, becomes fxOther.
func (b *fb) parseFx(lo, hi int) *fx {
	p := &fxParser{b: b, i: lo, hi: hi}
	x := p.add()
	if p.failed || x == nil || p.i != hi {
		return &fx{}
	}
	return x
}

func (p *fxParser) add() *fx {
	l := p.mul()
	for !p.failed && p.i < p.hi && (p.b.is(p.i, "+") || p.b.is(p.i, "-")) {
		op := p.b.text(p.i)[0]
		p.i++
		r := p.mul()
		if p.failed {
			return nil
		}
		l = &fx{kind: fxBin, op: op, l: l, r: r}
	}
	return l
}

func (p *fxParser) mul() *fx {
	l := p.unary()
	for !p.failed && p.i < p.hi && p.b.is(p.i, "*") {
		p.i++
		r := p.unary()
		if p.failed {
			return nil
		}
		l = &fx{kind: fxBin, op: '*', l: l, r: r}
	}
	return l
}

func (p *fxParser) unary() *fx {
	if p.i < p.hi && p.b.is(p.i, "-") {
		p.i++
		x := p.unary()
		if p.failed {
			return nil
		}
		return &fx{kind: fxNeg, l: x}
	}
	return p.primary()
}

func (p *fxParser) primary() *fx {
	b := p.b
	if p.i >= p.hi {
		p.failed = true
		return nil
	}
	t := b.toks[p.i]
	switch t.kind {
	case 's':
		p.i++
		return &fx{kind: fxStr, s: decodeLiteral(b.text(p.i - 1))}
	case 'c':
		p.i++
		return &fx{kind: fxChar, s: decodeLiteral(b.text(p.i - 1))}
	case 'n':
		p.i++
		if v, ok := parseJavaInt(b.text(p.i - 1)); ok {
			return &fx{kind: fxInt, n: v}
		}
		return &fx{}
	case 'i':
		w := b.text(p.i)
		if w == "true" || w == "false" {
			p.i++
			return &fx{kind: fxBool, s: w}
		}
		parts := []string{w}
		p.i++
		for p.i+1 < p.hi && b.is(p.i, ".") && b.isIdent(p.i+1) {
			parts = append(parts, b.text(p.i+1))
			p.i += 2
		}
		if p.i < p.hi && (b.is(p.i, "(") || b.is(p.i, "[") || b.is(p.i, "->") || b.is(p.i, "::") || b.is(p.i, "<")) {
			p.failed = true
			return nil
		}
		return &fx{kind: fxRef, ref: parts}
	case 'p':
		if b.is(p.i, "(") && b.mate[p.i] > p.i && b.mate[p.i] < p.hi+1 {
			cl := b.mate[p.i]
			p.i++
			x := p.add()
			if p.failed || p.i != cl {
				p.failed = true
				return nil
			}
			p.i = cl + 1
			return x
		}
	}
	p.failed = true
	return nil
}

// ---- pending constants -----------------------------------------------------------------

func (b *fb) setCtx(i int) {
	b.fn = b.fnAt[i]
	b.scopes = nil
	if fr := b.frAt[i]; fr != nil {
		b.scopes = fr.chain()
	}
	b.classStack = b.classStack[:0]
	if c := b.clsAt[i]; c != "" {
		b.classStack = strings.Split(c, ".")
	}
}

func (b *fb) claimRange(lo, hi int) {
	for k := lo; k < hi && k < len(b.toks); k++ {
		switch b.toks[k].kind {
		case 's', 'c', 'n':
			b.claimed[k] = true
		}
	}
}

func (b *fb) finishPending() {
	for _, p := range b.pending {
		b.setCtx(p.nameIdx)
		name := b.text(p.nameIdx)
		raw := string(b.src[b.toks[p.declLo].sb:b.toks[p.declHi-1].eb])
		if p.field != nil {
			v, _, ok := b.evalField(p.field)
			if ok || p.static {
				val := ""
				if ok {
					val = v.text()
					b.claimRange(p.valLo, p.hi)
				}
				b.addAt(observe.KindConstant, b.toks[p.nameIdx].sb, name, val, raw, nil)
			}
			continue
		}
		var used []string
		if v, ok := fold(p.isLocalVar.x, b.lookupIn(p.st.cls, b.scopes), &used, 0); ok {
			b.claimRange(p.valLo, p.hi)
			b.addAt(observe.KindConstant, b.toks[p.nameIdx].sb, name, v.text(), raw, nil)
		}
	}
}

// ---- emission ---------------------------------------------------------------------------

func (b *fb) emitAll() {
	defer b.emitDefsAndAssigns()
	for i, t := range b.toks {
		switch t.kind {
		case 's', 'c', 'n':
			if !b.claimed[i] {
				b.setCtx(i)
				src := b.text(i)
				val := src
				if t.kind != 'n' {
					val = decodeLiteral(src)
				}
				b.addAt(observe.KindLiteral, t.sb, "", val, src, nil)
			}
		case 'p':
			switch b.text(i) {
			case "(":
				b.maybeCall(i)
			case "->":
				if i+1 < len(b.toks) && (b.isWord(i+1, "true") || b.isWord(i+1, "false") || b.isWord(i+1, "null")) {
					b.setCtx(i)
					start := i - 1
					if b.is(i-1, ")") && b.mate[i-1] >= 0 {
						start = b.mate[i-1]
					}
					if start < 0 {
						start = i
					}
					b.addAt(observe.KindLiteral, b.toks[i+1].sb, "", b.text(i+1), string(b.src[b.toks[start].sb:b.toks[i+1].eb]), nil)
				}
			}
		}
	}
}

// chainBack returns the index of the first token of the dotted name ending at
// nameIdx, and the parts of the chain.
func (b *fb) chainBack(nameIdx int) (int, []string) {
	j := nameIdx
	parts := []string{b.text(nameIdx)}
	for j-2 >= 0 && b.is(j-1, ".") && b.isIdent(j-2) {
		j -= 2
		parts = append([]string{b.text(j)}, parts...)
	}
	return j, parts
}

func (b *fb) maybeCall(open int) {
	cl := b.mate[open]
	if cl < 0 || b.isDecl[open] {
		return
	}
	nameIdx := open - 1
	if b.is(nameIdx, ">") {
		if g := b.genericStart(nameIdx); g > 0 {
			nameIdx = g - 1
			if b.is(nameIdx, ".") { // Foo.<T>bar(...)
				nameIdx--
			}
		}
	}
	if !b.isIdent(nameIdx) {
		return
	}
	name := b.text(nameIdx)
	if notCallWords[name] {
		return
	}
	j, parts := b.chainBack(nameIdx)
	if b.is(j-1, "@") || b.isWord(j-1, "record") || b.isWord(j-1, "class") || b.isWord(j-1, "interface") || b.isWord(j-1, "enum") {
		return
	}
	b.setCtx(open)
	// a class-level call must sit inside an initializer
	if s := b.stmtAt[open]; s >= 0 {
		seen := false
		for k := s; k < j; k++ {
			if b.is(k, "=") {
				seen = true
				break
			}
		}
		if !seen {
			return
		}
	}
	isNew := b.isWord(j-1, "new")
	var sym string
	switch {
	case isNew:
		sym = b.imp.qualify(typeBase(strings.Join(parts, ".")))
	case name == "this" || name == "super":
		sym = name
	default:
		sym = b.symbolTokens(j, parts[:len(parts)-1], name)
	}
	args := b.classifyTokens(open, cl)
	rawLo := b.exprStart(j)
	raw := string(b.src[b.toks[rawLo].sb:b.toks[cl].eb])
	start := b.toks[nameIdx].sb
	if isNew {
		start = b.toks[j-1].sb
		raw = string(b.src[start:b.toks[cl].eb])
	}
	b.addAt(observe.KindCall, start, sym, "", raw, args)
}

// exprStart walks back from the first token j of a dotted name over receivers
// such as "new T(...)." and "a.b(...)." to the first token of the whole
// expression.
func (b *fb) exprStart(j int) int {
	for n := 0; n < 16 && b.is(j-1, "."); n++ {
		k := j - 2
		if b.is(k, ")") && b.mate[k] > 0 {
			k = b.mate[k] - 1
			if b.is(k, ">") {
				if g := b.genericStart(k); g > 0 {
					k = g - 1
				}
			}
		}
		if !b.isIdent(k) {
			break
		}
		for k-2 >= 0 && b.is(k-1, ".") && b.isIdent(k-2) {
			k -= 2
		}
		if b.isWord(k-1, "new") {
			k--
		}
		j = k
	}
	return j
}

// symbolTokens builds the symbol of a method call from the receiver chain
// parts written before the method name (chain starting at token j).
func (b *fb) symbolTokens(j int, recv []string, method string) string {
	if len(recv) > 0 {
		first := recv[0]
		if first == "this" {
			if len(recv) == 2 {
				if t := b.fieldType(recv[1]); t != "" {
					return b.imp.qualify(t) + "." + method
				}
			}
			return strings.Join(recv, ".") + "." + method
		}
		if first == "super" {
			return strings.Join(recv, ".") + "." + method
		}
		if t, found := b.varType(first); found {
			if t == "" {
				return strings.Join(recv, ".") + "." + method
			}
			return b.imp.symbolFor(recv, method, t)
		}
		return b.imp.symbolFor(recv, method, "")
	}
	// no name receiver: maybe a call or new expression result: a().m(), new X().m()
	if b.is(j-1, ".") && b.is(j-2, ")") && b.mate[j-2] >= 0 {
		if r := b.receiverSymbol(b.mate[j-2], 0); r != "" {
			return r + "." + method
		}
		return method
	}
	if b.is(j-1, ".") {
		return method
	}
	return b.imp.symbolFor(nil, method, "")
}

// receiverSymbol describes the value produced by the parenthesised group that
// starts at open: a constructor call, a method call or a cast/parenthesis.
func (b *fb) receiverSymbol(open, depth int) string {
	if depth > 8 || open <= 0 {
		return ""
	}
	nameIdx := open - 1
	if b.is(nameIdx, ">") {
		if g := b.genericStart(nameIdx); g > 0 {
			nameIdx = g - 1
		}
	}
	if !b.isIdent(nameIdx) {
		// (Type) value or (expr)
		return ""
	}
	j, parts := b.chainBack(nameIdx)
	if b.isWord(j-1, "new") {
		if t := typeBase(strings.Join(parts, ".")); t != "" {
			return b.imp.qualify(t)
		}
		return ""
	}
	if notCallWords[parts[len(parts)-1]] {
		return ""
	}
	name := parts[len(parts)-1]
	recv := parts[:len(parts)-1]
	var sym string
	if len(recv) == 0 && b.is(j-1, ".") && b.is(j-2, ")") && b.mate[j-2] >= 0 {
		sym = b.receiverSymbol(b.mate[j-2], depth+1) + "." + name
	} else {
		sym = b.symbolTokens(j, recv, name)
	}
	return sym + "()"
}

// classifyTokens splits the call arguments between open and cl at top-level
// commas and classifies each one.
func (b *fb) classifyTokens(open, cl int) []observe.Arg {
	var out []observe.Arg
	lo := open + 1
	for k := open + 1; k <= cl; k++ {
		if k < cl {
			if (b.is(k, "(") || b.is(k, "[") || b.is(k, "{")) && b.mate[k] > k {
				k = b.mate[k]
				continue
			}
			if b.is(k, "<") && k > 0 && b.isIdent(k-1) {
				if g := b.genericEnd(k); g > 0 && g < cl && startsUpper(b.text(k-1)) {
					k = g
					continue
				}
			}
		}
		if k == cl || b.is(k, ",") {
			if k > lo {
				out = append(out, b.classifySlice(lo, k))
			}
			lo = k + 1
		}
	}
	return out
}

func startsUpper(s string) bool { return s != "" && s[0] >= 'A' && s[0] <= 'Z' }

func (b *fb) classifySlice(lo, hi int) observe.Arg {
	text := string(b.src[b.toks[lo].sb:b.toks[hi-1].eb])
	if hi-lo == 1 {
		t := b.toks[lo]
		switch t.kind {
		case 's', 'c':
			b.claimed[lo] = true
			return observe.Arg{Kind: observe.ArgLiteral, Value: observe.Sanitize(decodeLiteral(text)), LitType: observe.LitString}
		case 'n':
			b.claimed[lo] = true
			return observe.Arg{Kind: observe.ArgLiteral, Value: text, LitType: observe.LitNumber}
		case 'i':
			switch text {
			case "true", "false":
				return observe.Arg{Kind: observe.ArgLiteral, Value: text, LitType: observe.LitBool}
			case "null":
				return observe.Arg{Kind: observe.ArgLiteral, Value: text, LitType: observe.LitNull}
			}
		}
	}
	if hi-lo == 2 && b.is(lo, "-") && b.toks[lo+1].kind == 'n' {
		b.claimed[lo+1] = true
		return observe.Arg{Kind: observe.ArgLiteral, Value: "-" + b.text(lo+1), LitType: observe.LitNumber}
	}
	x := b.parseFx(lo, hi)
	if x.kind == fxRef {
		a := observe.Arg{Kind: observe.ArgIdentifier, Value: observe.Sanitize(strings.Join(x.ref, "."))}
		if v, prov, ok := b.lookupIn(b.classPath(), b.scopes)(x.ref); ok {
			setResolved(&a, v, prov)
		}
		return a
	}
	a := observe.Arg{Kind: observe.ArgExpression, Value: observe.ClipRaw(text)}
	if x.kind == fxBin || x.kind == fxNeg {
		var used []string
		if v, ok := fold(x, b.lookupIn(b.classPath(), b.scopes), &used, 0); ok {
			if len(used) == 0 {
				used = []string{"literal expression"}
			}
			setResolved(&a, v, used)
			b.claimRange(lo, hi)
		}
	}
	return a
}

// emitDefsAndAssigns reports the method definitions and the local
// declarations with initializers that the structure pass collected.
func (b *fb) emitDefsAndAssigns() {
	for _, d := range b.defs {
		b.setCtx(d.nameIdx)
		b.fn = d.name
		var args []observe.Arg
		for _, p := range d.params {
			args = append(args, observe.Arg{Kind: observe.ArgIdentifier, Value: observe.Sanitize(p)})
		}
		b.addAt(observe.KindDefinition, b.toks[d.nameIdx].sb, d.name, "method", "def "+d.name+"("+strings.Join(d.params, ", ")+")", args)
	}
	for _, a := range b.assigns {
		b.setCtx(a.nameIdx)
		if a.valLo < 0 {
			b.addAt(observe.KindAssignment, b.toks[a.nameIdx].sb, b.text(a.nameIdx), a.how, b.text(a.nameIdx), []observe.Arg{nullArg()})
			continue
		}
		b.emitAssign(a.nameIdx, a.valLo, a.valHi, a.how)
	}
	b.emitReassignments()
}

func (b *fb) emitAssign(nameIdx, valLo, valHi int, how string) {
	saved := append([]bool(nil), b.claimed[valLo:valHi]...)
	arg := b.classifySlice(valLo, valHi)
	copy(b.claimed[valLo:valHi], saved)
	raw := string(b.src[b.toks[nameIdx].sb:b.toks[valHi-1].eb])
	b.addAt(observe.KindAssignment, b.toks[nameIdx].sb, b.text(nameIdx), how, raw, []observe.Arg{arg})
}

// adjacent reports whether token i is punctuation s written directly after the
// token before it.
func (b *fb) adjacent(i int, s string) bool {
	return b.is(i, s) && i > 0 && b.toks[i-1].eb == b.toks[i].sb
}

// emitReassignments reports, inside method bodies, `x = v`, `this.x = v`, the
// compound forms and x++ (the last two with an unread value), and loop
// variables of a for-each.
func (b *fb) emitReassignments() {
	for i := range b.toks {
		if !b.isIdent(i) || b.fnAt[i] == "" || b.declared[i] {
			continue
		}
		how := ""
		if b.is(i-1, ".") {
			if !b.isWord(i-2, "this") {
				continue
			}
			how = observe.AssignThis
		}
		opaque := false
		switch {
		case b.is(i+1, "=") && !b.adjacent(i+2, "="):
			b.setCtx(i)
			if end := b.exprEnd(i + 2); end > i+2 {
				b.emitAssign(i, i+2, end, how)
			} else { // empty, or too long to be a value worth reading
				b.addAt(observe.KindAssignment, b.toks[i].sb, b.text(i), how, b.text(i), []observe.Arg{opaqueArg()})
			}
			continue
		case b.is(i+1, ":") && b.isIdent(i-1) && b.inForHead(i):
			how, opaque = observe.AssignDeclare, true
		case (b.is(i+1, "+") && b.adjacent(i+2, "+")) || (b.is(i+1, "-") && b.adjacent(i+2, "-")),
			(b.is(i-1, "+") && b.is(i-2, "+") && b.adjacent(i-1, "+")) || (b.is(i-1, "-") && b.is(i-2, "-") && b.adjacent(i-1, "-")):
			opaque = true
		case (b.is(i+1, "+") || b.is(i+1, "-") || b.is(i+1, "*") || b.is(i+1, "/") || b.is(i+1, "%") ||
			b.is(i+1, "&") || b.is(i+1, "|") || b.is(i+1, "^")) && b.adjacent(i+2, "="),
			(b.is(i+1, "<") && b.adjacent(i+2, "<") && b.adjacent(i+3, "=")),
			(b.is(i+1, ">") && b.adjacent(i+2, ">") && (b.adjacent(i+3, "=") || (b.adjacent(i+3, ">") && b.adjacent(i+4, "=")))):
			opaque = true
		}
		if opaque {
			b.setCtx(i)
			b.addAt(observe.KindAssignment, b.toks[i].sb, b.text(i), how, b.text(i), []observe.Arg{opaqueArg()})
		}
	}
}

// maxValueTokens bounds the right-hand side that is read, so that a hostile
// chain of assignments cannot make the pass quadratic.
const maxValueTokens = 64

// exprEnd is the token after the expression that starts at lo, or -1 when it is
// longer than maxValueTokens.
func (b *fb) exprEnd(lo int) int {
	for k := lo; k < len(b.toks); k++ {
		if k-lo > maxValueTokens {
			return -1
		}
		switch {
		case b.is(k, "(") || b.is(k, "[") || b.is(k, "{"):
			if b.mate[k] < 0 {
				return k
			}
			k = b.mate[k]
		case b.is(k, ";") || b.is(k, ",") || b.is(k, ")") || b.is(k, "]") || b.is(k, "}"):
			return k
		}
		if k-lo > maxValueTokens {
			return -1
		}
	}
	return len(b.toks)
}

// inForHead reports whether token i sits in `for ( T i :`.
func (b *fb) inForHead(i int) bool {
	for k := i - 1; k >= 0 && k > i-12; k-- {
		if b.is(k, "(") {
			return b.isWord(k-1, "for")
		}
	}
	return false
}
