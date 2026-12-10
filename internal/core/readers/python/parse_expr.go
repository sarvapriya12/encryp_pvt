package python

import (
	"context"
)

// parse_expr.go: recursive-descent parser for Python expressions. Errors are
// raised with panic(parseErr{}) and recovered at statement level, where the
// parser falls back to scanning the statement for calls.

type parseErr struct{ pos int }

type parser struct {
	ctx   context.Context
	src   string
	toks  []token
	i     int
	depth int
	steps int
}

const (
	maxExprDepth = 200
	maxChain     = 20000 // longest operator or trailer chain parsed as one expression
)

func (p *parser) fail() { panic(parseErr{p.cur().start}) }

func (p *parser) cur() *token {
	if p.i >= len(p.toks) {
		p.i = len(p.toks) - 1 // never run past the EOF token
	}
	return &p.toks[p.i]
}

func (p *parser) peek(n int) *token {
	if p.i+n < len(p.toks) {
		return &p.toks[p.i+n]
	}
	return &p.toks[len(p.toks)-1]
}

func (p *parser) prevEnd() int {
	i := p.i
	if i > len(p.toks) {
		i = len(p.toks)
	}
	if i == 0 {
		return 0
	}
	return p.toks[i-1].end
}

func (p *parser) isOp(s string) bool {
	t := p.cur()
	return t.kind == tkOp && t.text == s
}

func (p *parser) isName(s string) bool {
	t := p.cur()
	return t.kind == tkName && t.text == s
}

func (p *parser) acceptOp(s string) bool {
	if p.isOp(s) {
		p.i++
		return true
	}
	return false
}

func (p *parser) acceptName(s string) bool {
	if p.isName(s) {
		p.i++
		return true
	}
	return false
}

func (p *parser) expectOp(s string) {
	if !p.acceptOp(s) {
		p.fail()
	}
}

func (p *parser) expectName(s string) {
	if !p.acceptName(s) {
		p.fail()
	}
}

var keywords = map[string]bool{
	"False": true, "None": true, "True": true, "and": true, "as": true, "assert": true, "async": true,
	"await": true, "break": true, "class": true, "continue": true, "def": true, "del": true, "elif": true,
	"else": true, "except": true, "finally": true, "for": true, "from": true, "global": true, "if": true,
	"import": true, "in": true, "is": true, "lambda": true, "nonlocal": true, "not": true, "or": true,
	"pass": true, "raise": true, "return": true, "try": true, "while": true, "with": true, "yield": true,
}

func (p *parser) enter() {
	p.depth++
	if p.depth > maxExprDepth {
		p.fail()
	}
}
func (p *parser) leave() { p.depth-- }

func (p *parser) mk(k ekind, start int) *expr {
	return &expr{kind: k, start: start, end: p.prevEnd()}
}

// startsExpr reports whether the current token can begin an expression.
func (p *parser) startsExpr() bool {
	t := p.cur()
	switch t.kind {
	case tkName:
		switch t.text {
		case "lambda", "not", "await", "None", "True", "False", "yield":
			return true
		}
		return !keywords[t.text]
	case tkNumber, tkString:
		return true
	case tkOp:
		switch t.text {
		case "(", "[", "{", "-", "+", "~", "...", "*":
			return true
		}
	}
	return false
}

// parseTest parses a lambda or a conditional expression.
func (p *parser) parseTest() *expr {
	p.enter()
	defer p.leave()
	if p.isName("lambda") {
		return p.parseLambda()
	}
	start := p.cur().start
	e := p.parseOr()
	if p.isName("if") {
		p.i++
		cond := p.parseOr()
		p.expectName("else")
		alt := p.parseTest()
		n := p.mk(eSeq, start)
		n.s = "cond"
		n.kids = []*expr{e, cond, alt}
		return n
	}
	return e
}

func (p *parser) parseLambda() *expr {
	start := p.cur().start
	p.i++
	var kids []*expr
	for !p.isOp(":") {
		if p.cur().kind == tkEOF || p.cur().kind == tkNewline {
			p.fail()
		}
		if p.isOp("*") || p.isOp("**") || p.isOp("/") {
			p.i++
			continue
		}
		if p.cur().kind != tkName {
			p.fail()
		}
		p.i++
		if p.acceptOp("=") {
			kids = append(kids, p.parseTest())
		}
		if !p.acceptOp(",") {
			break
		}
	}
	p.expectOp(":")
	kids = append(kids, p.parseTest())
	n := p.mk(eSeq, start)
	n.s = "lambda"
	n.kids = kids
	return n
}

// parseNamed parses a test with an optional walrus.
func (p *parser) parseNamed() *expr {
	start := p.cur().start
	e := p.parseTest()
	if p.isOp(":=") {
		p.i++
		v := p.parseTest()
		n := p.mk(eSeq, start)
		n.s = "walrus"
		n.kids = []*expr{v}
		return n
	}
	return e
}

func (p *parser) parseStarNamed() *expr {
	if p.isOp("*") {
		start := p.cur().start
		p.i++
		v := p.parseBinary(1)
		n := p.mk(eSeq, start)
		n.s = "star"
		n.kids = []*expr{v}
		return n
	}
	return p.parseNamed()
}

func (p *parser) parseOr() *expr {
	start := p.cur().start
	left := p.parseAnd()
	for p.isName("or") {
		p.i++
		right := p.parseAnd()
		left = p.bin("or", start, left, right)
	}
	return left
}

func (p *parser) bin(op string, start int, a, b *expr) *expr {
	n := p.mk(eBin, start)
	n.s, n.a, n.b = op, a, b
	return n
}

func (p *parser) parseAnd() *expr {
	start := p.cur().start
	left := p.parseNot()
	for p.isName("and") {
		p.i++
		right := p.parseNot()
		left = p.bin("and", start, left, right)
	}
	return left
}

func (p *parser) parseNot() *expr {
	if p.isName("not") {
		p.enter()
		defer p.leave()
		start := p.cur().start
		p.i++
		v := p.parseNot()
		n := p.mk(eUnary, start)
		n.s, n.a = "not", v
		return n
	}
	return p.parseComparison()
}

func (p *parser) parseComparison() *expr {
	start := p.cur().start
	left := p.parseBinary(1)
	for {
		t := p.cur()
		op := ""
		switch {
		case t.kind == tkOp && (t.text == "<" || t.text == ">" || t.text == "==" || t.text == ">=" || t.text == "<=" || t.text == "!=" || t.text == "<>"):
			op = t.text
			p.i++
		case t.kind == tkName && t.text == "in":
			op = "in"
			p.i++
		case t.kind == tkName && t.text == "is":
			op = "is"
			p.i++
			if p.isName("not") {
				p.i++
				op = "is not"
			}
		case t.kind == tkName && t.text == "not" && p.peek(1).kind == tkName && p.peek(1).text == "in":
			op = "not in"
			p.i += 2
		default:
			return left
		}
		right := p.parseBinary(1)
		left = p.bin(op, start, left, right)
	}
}

var binPrec = map[string]int{"|": 1, "^": 2, "&": 3, "<<": 4, ">>": 4, "+": 5, "-": 5, "*": 6, "/": 6, "//": 6, "%": 6, "@": 6}

func (p *parser) parseBinary(minPrec int) *expr {
	p.enter()
	defer p.leave()
	start := p.cur().start
	left := p.parseFactor()
	for n := 0; ; n++ {
		t := p.cur()
		if t.kind != tkOp {
			return left
		}
		prec, ok := binPrec[t.text]
		if !ok || prec < minPrec {
			return left
		}
		if n > maxChain {
			p.fail()
		}
		p.i++
		right := p.parseBinary(prec + 1)
		left = p.bin(t.text, start, left, right)
	}
}

func (p *parser) parseFactor() *expr {
	t := p.cur()
	if t.kind == tkOp && (t.text == "-" || t.text == "+" || t.text == "~") {
		p.enter()
		defer p.leave()
		start := t.start
		p.i++
		v := p.parseFactor()
		n := p.mk(eUnary, start)
		n.s, n.a = t.text, v
		return n
	}
	return p.parsePower()
}

func (p *parser) parsePower() *expr {
	start := p.cur().start
	base := p.parseAwait()
	if p.isOp("**") {
		p.i++
		exp := p.parseFactor()
		return p.bin("**", start, base, exp)
	}
	return base
}

func (p *parser) parseAwait() *expr {
	if p.isName("await") {
		nt := p.peek(1)
		if nt.kind == tkName || nt.kind == tkNumber || nt.kind == tkString || (nt.kind == tkOp && (nt.text == "(" || nt.text == "[" || nt.text == "{")) {
			if !(nt.kind == tkName && keywords[nt.text] && nt.text != "None" && nt.text != "True" && nt.text != "False" && nt.text != "lambda") {
				start := p.cur().start
				p.i++
				v := p.parsePrimary()
				n := p.mk(eOther, start)
				n.s = "await"
				n.kids = []*expr{v}
				return n
			}
		}
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() *expr {
	p.enter()
	defer p.leave()
	e := p.parseAtom()
	for n := 0; ; n++ {
		t := p.cur()
		if t.kind != tkOp {
			return e
		}
		if n > maxChain {
			p.fail()
		}
		switch t.text {
		case ".":
			p.i++
			nt := p.cur()
			if nt.kind != tkName {
				p.fail()
			}
			p.i++
			n := p.mk(eAttr, e.start)
			n.a, n.s = e, nt.text
			e = n
		case "(":
			p.i++
			args := p.parseCallArgs()
			n := p.mk(eCall, e.start)
			n.a, n.args = e, args
			e = n
		case "[":
			p.i++
			kids := p.parseSubscript()
			n := p.mk(eSubscript, e.start)
			n.a, n.kids = e, kids
			e = n
		default:
			return e
		}
	}
}

// parseCallArgs parses call arguments after the opening parenthesis and the closing one.
func (p *parser) parseCallArgs() []*carg {
	var args []*carg
	for !p.isOp(")") {
		p.steps++
		a := &carg{start: p.cur().start}
		switch {
		case p.isOp("*"):
			p.i++
			a.star = 1
			a.val = p.parseTest()
		case p.isOp("**"):
			p.i++
			a.star = 2
			a.val = p.parseTest()
		case p.cur().kind == tkName && p.peek(1).kind == tkOp && p.peek(1).text == "=":
			a.name = p.cur().text
			p.i += 2
			a.val = p.parseTest()
		default:
			a.val = p.parseNamed()
			if p.isName("for") || (p.isName("async") && p.peek(1).kind == tkName && p.peek(1).text == "for") {
				a.val = p.parseComprehension(a.val, a.val.start, "gen")
			}
		}
		a.end = p.prevEnd()
		args = append(args, a)
		if !p.acceptOp(",") {
			break
		}
	}
	p.expectOp(")")
	return args
}

func (p *parser) parseSubscript() []*expr {
	var kids []*expr
	for !p.isOp("]") {
		if p.isOp(":") {
			p.i++
			continue
		}
		if p.isOp(",") {
			p.i++
			continue
		}
		kids = append(kids, p.parseStarNamed())
		if p.cur().kind == tkEOF || p.cur().kind == tkNewline {
			p.fail()
		}
	}
	p.expectOp("]")
	return kids
}

// parseComprehension parses the for/if clauses after the element expression.
func (p *parser) parseComprehension(elem *expr, start int, kind string, extra ...*expr) *expr {
	kids := append([]*expr{elem}, extra...)
	for {
		if p.isName("async") && p.peek(1).kind == tkName && p.peek(1).text == "for" {
			p.i++
		}
		if !p.isName("for") {
			break
		}
		p.i++
		for {
			if p.isName("in") {
				break
			}
			if p.isOp("*") {
				p.i++
			}
			kids = append(kids, p.parseBinary(1))
			if !p.acceptOp(",") {
				break
			}
		}
		p.expectName("in")
		kids = append(kids, p.parseOr())
		for p.isName("if") {
			p.i++
			c := p.parseOr()
			if p.isOp(":=") {
				p.i++
				c = p.parseTest()
			}
			kids = append(kids, c)
		}
	}
	n := p.mk(eSeq, start)
	n.s = kind
	n.kids = kids
	return n
}

func (p *parser) isCompStart() bool {
	return p.isName("for") || (p.isName("async") && p.peek(1).kind == tkName && p.peek(1).text == "for")
}

func (p *parser) parseAtom() *expr {
	t := p.cur()
	switch t.kind {
	case tkName:
		switch t.text {
		case "True", "False", "None":
			p.i++
			n := p.mk(eConst, t.start)
			n.s = t.text
			return n
		case "yield":
			return p.parseYield()
		}
		if keywords[t.text] {
			p.fail()
		}
		p.i++
		n := p.mk(eName, t.start)
		n.s = t.text
		return n
	case tkNumber:
		p.i++
		n := p.mk(eNum, t.start)
		n.s = t.text
		return n
	case tkString:
		return p.parseStrings()
	case tkOp:
		switch t.text {
		case "...":
			p.i++
			n := p.mk(eConst, t.start)
			n.s = "..."
			return n
		case "(":
			return p.parseParen()
		case "[":
			return p.parseBracket()
		case "{":
			return p.parseBrace()
		}
	}
	p.fail()
	return nil
}

func (p *parser) parseYield() *expr {
	start := p.cur().start
	p.i++
	var kids []*expr
	if p.acceptName("from") {
		kids = append(kids, p.parseTest())
	} else if p.startsExpr() {
		kids = append(kids, p.parseStarList()...)
	}
	n := p.mk(eOther, start)
	n.s = "yield"
	n.kids = kids
	return n
}

// parseStarList parses comma-separated star-expressions and returns the items.
func (p *parser) parseStarList() []*expr {
	var items []*expr
	for {
		items = append(items, p.parseStarNamed())
		if !p.isOp(",") {
			return items
		}
		p.i++
		if !p.startsExpr() {
			return items
		}
	}
}

func (p *parser) parseParen() *expr {
	start := p.cur().start
	p.i++
	if p.isOp(")") {
		p.i++
		n := p.mk(eSeq, start)
		n.s = "tuple"
		return n
	}
	var first *expr
	if p.isName("yield") {
		first = p.parseYield()
		p.expectOp(")")
		first.start, first.end = start, p.prevEnd()
		return first
	}
	first = p.parseStarNamed()
	if p.isCompStart() {
		g := p.parseComprehension(first, start, "gen")
		p.expectOp(")")
		g.start, g.end = start, p.prevEnd()
		return g
	}
	if p.isOp(",") {
		items := []*expr{first}
		for p.acceptOp(",") {
			if p.isOp(")") {
				break
			}
			items = append(items, p.parseStarNamed())
		}
		p.expectOp(")")
		n := p.mk(eSeq, start)
		n.s, n.kids = "tuple", items
		return n
	}
	p.expectOp(")")
	if first.kind == eSeq && first.s == "star" {
		n := p.mk(eSeq, start)
		n.s, n.kids = "tuple", []*expr{first}
		return n
	}
	first.start, first.end = start, p.prevEnd()
	return first
}

func (p *parser) parseBracket() *expr {
	start := p.cur().start
	p.i++
	var items []*expr
	for !p.isOp("]") {
		items = append(items, p.parseStarNamed())
		if len(items) == 1 && p.isCompStart() {
			g := p.parseComprehension(items[0], start, "comp")
			p.expectOp("]")
			g.start, g.end = start, p.prevEnd()
			return g
		}
		if !p.acceptOp(",") {
			break
		}
	}
	p.expectOp("]")
	n := p.mk(eSeq, start)
	n.s, n.kids = "list", items
	return n
}

func (p *parser) parseBrace() *expr {
	start := p.cur().start
	p.i++
	var items []*expr
	first := true
	isDict := false
	for !p.isOp("}") {
		var k *expr
		if p.isOp("**") {
			p.i++
			k = p.parseBinary(1)
			isDict = true
			items = append(items, k)
		} else {
			k = p.parseStarNamed()
			if p.isOp(":") {
				p.i++
				v := p.parseTest()
				isDict = true
				if first && p.isCompStart() {
					g := p.parseComprehension(k, start, "comp", v)
					p.expectOp("}")
					g.start, g.end = start, p.prevEnd()
					return g
				}
				items = append(items, k, v)
			} else {
				if first && p.isCompStart() {
					g := p.parseComprehension(k, start, "comp")
					p.expectOp("}")
					g.start, g.end = start, p.prevEnd()
					return g
				}
				items = append(items, k)
			}
		}
		first = false
		if !p.acceptOp(",") {
			break
		}
	}
	p.expectOp("}")
	n := p.mk(eSeq, start)
	n.s, n.kids = "set", items
	if isDict {
		n.s = "dict"
	}
	return n
}

// parseStrings parses one or more adjacent string tokens as one expression.
func (p *parser) parseStrings() *expr {
	start := p.cur().start
	var toks []*token
	for p.cur().kind == tkString {
		toks = append(toks, p.cur())
		p.i++
	}
	se := &strExpr{}
	for n, t := range toks {
		isBytes := t.str.flags&sfBytes != 0
		if n == 0 {
			se.isBytes = isBytes
		} else if se.isBytes != isBytes {
			p.i -= len(toks) - n
			p.fail()
		}
		p.addStringParts(se, t)
	}
	e := p.mk(eStr, start)
	e.str = se
	return e
}

func (se *strExpr) addLit(s string) {
	if s == "" {
		return
	}
	if n := len(se.parts); n > 0 && !se.parts[n-1].isHole {
		se.parts[n-1].lit += s
		return
	}
	se.parts = append(se.parts, part{lit: s})
}

func (p *parser) addStringParts(se *strExpr, t *token) {
	st := t.str
	raw := st.flags&sfRaw != 0
	isBytes := st.flags&sfBytes != 0
	if st.flags&sfF == 0 {
		se.addLit(decodeBody(p.src[st.bodyStart:st.bodyEnd], raw, isBytes))
		return
	}
	se.isF = true
	pos := st.bodyStart
	for _, h := range st.holes {
		if !h.top {
			// a hole inside a format spec: kept so its calls are seen, never folded
			se.parts = append(se.parts, part{isHole: true, hole: p.parseHole(h)})
			continue
		}
		se.addLit(unbrace(decodeBody(p.src[pos:h.open], raw, false)))
		pos = h.close + 1
		he := p.parseHole(h)
		pt := part{isHole: true, plain: h.plain, hole: he, unknown: he == nil}
		se.parts = append(se.parts, pt)
	}
	if pos < st.bodyEnd {
		se.addLit(unbrace(decodeBody(p.src[pos:st.bodyEnd], raw, false)))
	}
}

// parseHole parses the expression of an f-string hole. It returns nil when the
// text is not a valid expression.
func (p *parser) parseHole(h hole) (e *expr) {
	toks, err := lex(p.ctx, p.src, h.start, h.end, true)
	if err != nil || len(toks) <= 1 {
		return nil
	}
	sub := &parser{ctx: p.ctx, src: p.src, toks: toks, depth: p.depth}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(parseErr); !ok {
				panic(r)
			}
			e = nil
		}
	}()
	items := sub.parseStarList()
	if sub.cur().kind != tkEOF {
		return nil
	}
	if len(items) == 1 {
		e = items[0]
	} else {
		e = &expr{kind: eSeq, s: "tuple", kids: items, start: h.start, end: h.end}
	}
	return e
}
