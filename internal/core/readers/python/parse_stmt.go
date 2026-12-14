package python

// parse_stmt.go: statement-level parser with error recovery. A statement that
// does not parse is skipped to the end of its logical line after a fallback
// scan that still finds the calls written in it (Python 2 print statements and
// other malformed code are common in real repositories).

const maxFallbackSteps = 200000

func (p *parser) try(f func()) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, is := r.(parseErr); !is {
				panic(r)
			}
			ok = false
		}
	}()
	f()
	return true
}

// parseFile parses all tokens into statements.
func (p *parser) parseFile() []*stmt {
	return p.parseStmts(false)
}

func (p *parser) parseStmts(untilDedent bool) []*stmt {
	var out []*stmt
	for {
		p.steps++
		if p.steps&0xfff == 0 && p.ctx != nil && p.ctx.Err() != nil {
			panic(p.ctx.Err())
		}
		t := p.cur()
		switch t.kind {
		case tkEOF:
			return out
		case tkDedent:
			p.i++
			if untilDedent {
				return out
			}
		case tkIndent:
			p.i++
			if p.depth > 150 {
				// absurd nesting: flatten instead of recursing further
				continue
			}
			p.depth++
			nested := p.parseStmts(true)
			p.depth--
			out = append(out, &stmt{kind: stBlock, start: t.start, body: nested})
		case tkNewline:
			p.i++
		default:
			out = append(out, p.parseStatement()...)
		}
	}
}

func (p *parser) skipToNewline() {
	for {
		t := p.cur()
		switch t.kind {
		case tkEOF:
			return
		case tkNewline:
			p.i++
			return
		}
		p.i++
	}
}

// lineEnd returns the index of the NEWLINE (or EOF) token that ends the
// logical line containing token index i.
func (p *parser) lineEnd(i int) int {
	for i < len(p.toks) && p.toks[i].kind != tkNewline && p.toks[i].kind != tkEOF {
		i++
	}
	return i
}

func (p *parser) parseStatement() []*stmt {
	t := p.cur()
	if t.kind == tkOp && t.text == "@" {
		return p.parseDecorated()
	}
	if t.kind == tkName {
		switch t.text {
		case "if", "elif", "while", "else", "try", "finally", "for", "except", "with", "def", "class", "async":
			return p.parseCompound()
		case "match", "case":
			if p.looksLikeMatch() {
				return p.parseCompound()
			}
		}
	}
	return p.parseSimpleLine()
}

// looksLikeMatch decides whether a line starting with the soft keyword match or
// case is a match/case clause: the logical line ends with ':' and the next token
// does not continue an ordinary expression or assignment.
func (p *parser) looksLikeMatch() bool {
	end := p.lineEnd(p.i)
	if end-1 <= p.i || p.toks[end-1].kind != tkOp || p.toks[end-1].text != ":" {
		return false
	}
	n := p.peek(1)
	if n.kind == tkOp {
		switch n.text {
		case "=", ".", ",", ")", ":", ":=", "+=", "-=", "*=", "/=", "|=", "&=":
			return false
		}
	}
	return true
}

func (p *parser) parseDecorated() []*stmt {
	var decos []*expr
	start := p.cur().start
	for p.isOp("@") {
		p.i++
		ok := p.try(func() {
			decos = append(decos, p.parseNamed())
			if p.cur().kind != tkNewline {
				p.fail()
			}
		})
		if !ok {
			// keep what the line holds
			lo := p.i
			end := p.lineEnd(lo)
			decos = append(decos, p.fallbackScan(lo-1, end)...)
			p.i = end
		}
		p.skipToNewline()
	}
	rest := p.parseStatement()
	if len(rest) > 0 && (rest[0].kind == stDef || rest[0].kind == stClass) {
		rest[0].exprs = append(decos, rest[0].exprs...)
		rest[0].start = start
		return rest
	}
	return append([]*stmt{{kind: stExpr, start: start, end: p.prevEnd(), exprs: decos}}, rest...)
}

// parseBody parses the body after a compound statement header's colon.
func (p *parser) parseBody() []*stmt {
	if p.cur().kind == tkNewline {
		p.i++
		if p.cur().kind == tkIndent {
			p.i++
			p.depth++
			defer func() { p.depth-- }()
			if p.depth > 150 {
				return nil
			}
			return p.parseStmts(true)
		}
		return nil
	}
	return p.parseSimpleLine()
}

func (p *parser) parseCompound() []*stmt {
	startIdx := p.i
	t := p.cur()
	st := &stmt{kind: stCompound, start: t.start}
	if t.text == "async" {
		p.i++
	}
	kw := p.cur().text
	st.keyword = kw
	ok := p.try(func() {
		switch kw {
		case "if", "elif", "while":
			if p.cur().kind != tkName {
				p.fail()
			}
			p.i++
			st.exprs = append(st.exprs, p.parseNamed())
			p.expectOp(":")
		case "else", "try", "finally":
			p.i++
			p.expectOp(":")
		case "for":
			p.i++
			p.parseTargets(st)
			p.expectName("in")
			st.exprs = append(st.exprs, p.parseStarList()...)
			p.expectOp(":")
		case "with":
			p.i++
			p.parseWith(st)
			p.expectOp(":")
		case "except":
			p.i++
			p.acceptOp("*")
			if !p.isOp(":") {
				st.exprs = append(st.exprs, p.parseTest())
				if p.acceptOp(",") || p.acceptName("as") {
					st.targets = append(st.targets, p.parseBinary(1))
				}
			}
			p.expectOp(":")
		case "def":
			p.parseDef(st)
		case "class":
			p.parseClass(st)
		case "match":
			p.i++
			st.exprs = append(st.exprs, p.parseStarList()...)
			p.expectOp(":")
		case "case":
			p.parseCase(st)
		default:
			p.fail() // "async" before something else
		}
	})
	if !ok {
		// a malformed header: keep the calls it holds and still read the body
		end := p.lineEnd(startIdx)
		st.exprs, st.sig, st.targets = p.fallbackScan(startIdx, end), nil, nil
		p.i = end
	}
	st.body = p.parseBody()
	st.end = p.prevEnd()
	return []*stmt{st}
}

// parseTargets parses loop targets up to the 'in' keyword.
func (p *parser) parseTargets(st *stmt) {
	for {
		if p.isName("in") {
			return
		}
		p.acceptOp("*")
		st.targets = append(st.targets, p.parseBinary(1))
		if !p.acceptOp(",") {
			return
		}
	}
}

func (p *parser) parseWith(st *stmt) {
	// A parenthesised list of items: with (a() as x, b() as y):
	if p.isOp("(") {
		save := p.i
		ok := p.try(func() {
			p.i++
			for !p.isOp(")") {
				p.parseWithItem(st)
				if !p.acceptOp(",") {
					break
				}
			}
			p.expectOp(")")
			if !p.isOp(":") {
				p.fail()
			}
		})
		if ok {
			return
		}
		p.i = save
		st.exprs, st.targets = nil, nil
	}
	for {
		p.parseWithItem(st)
		if !p.acceptOp(",") {
			return
		}
	}
}

func (p *parser) parseWithItem(st *stmt) {
	st.exprs = append(st.exprs, p.parseTest())
	if p.acceptName("as") {
		st.targets = append(st.targets, p.parseBinary(1))
	}
}

// parseCase skips a case pattern and parses the optional guard.
func (p *parser) parseCase(st *stmt) {
	p.i++
	depth := 0
	guard := -1
	for {
		t := p.cur()
		if t.kind == tkEOF || t.kind == tkNewline {
			p.fail()
		}
		if t.kind == tkOp {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			case ":":
				if depth == 0 {
					goto found
				}
			}
		} else if t.kind == tkName && t.text == "if" && depth == 0 && guard < 0 {
			guard = p.i
		}
		p.i++
	}
found:
	colon := p.i
	if guard >= 0 {
		p.i = guard + 1
		st.exprs = append(st.exprs, p.parseNamed())
		if p.i != colon {
			p.fail()
		}
	}
	p.expectOp(":")
}

func (p *parser) parseDef(st *stmt) {
	st.kind = stDef
	p.i++ // def
	nt := p.cur()
	if nt.kind != tkName {
		p.fail()
	}
	st.name = nt.text
	st.nameAt = nt.start
	p.i++
	p.expectOp("(")
	// parameters: split on top-level commas
	for !p.isOp(")") {
		if p.cur().kind == tkEOF || p.cur().kind == tkNewline {
			p.fail()
		}
		stars := ""
		for p.isOp("*") || p.isOp("**") || p.isOp("/") {
			if !p.isOp("/") {
				stars += p.cur().text
			}
			p.i++
		}
		if p.cur().kind == tkName {
			st.params = append(st.params, p.cur().text)
			st.sigParams = append(st.sigParams, stars+p.cur().text)
			p.i++
		}
		if p.acceptOp(":") {
			st.sig = append(st.sig, p.parseTest()) // annotation
		}
		if p.acceptOp("=") {
			st.sig = append(st.sig, p.parseTest())
		}
		// python 2 tuple parameters or other junk: skip to the separator
		if !p.isOp(",") && !p.isOp(")") {
			p.skipBalanced(func(t *token) bool {
				return t.kind == tkOp && (t.text == "," || t.text == ")")
			})
		}
		if !p.acceptOp(",") {
			break
		}
	}
	p.expectOp(")")
	if p.acceptOp("->") {
		st.sig = append(st.sig, p.parseTest())
	}
	p.expectOp(":")
}

// skipBalanced advances to the first token (at bracket depth 0) that stop
// accepts, without consuming it.
func (p *parser) skipBalanced(stop func(*token) bool) {
	depth := 0
	for {
		t := p.cur()
		if t.kind == tkEOF || t.kind == tkNewline {
			p.fail()
		}
		if depth == 0 && stop(t) {
			return
		}
		if t.kind == tkOp {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
				if depth < 0 {
					return
				}
			}
		}
		p.i++
	}
}

func (p *parser) parseClass(st *stmt) {
	st.kind = stClass
	p.i++
	nt := p.cur()
	if nt.kind != tkName {
		p.fail()
	}
	st.name = nt.text
	p.i++
	if p.acceptOp("(") {
		for _, a := range p.parseCallArgs() {
			st.exprs = append(st.exprs, a.val)
		}
	}
	p.expectOp(":")
}

// parseSimpleLine parses ';'-separated simple statements up to the end of the line.
func (p *parser) parseSimpleLine() []*stmt {
	var out []*stmt
	for {
		startIdx := p.i
		var st *stmt
		ok := p.try(func() {
			st = p.parseSimple()
			t := p.cur()
			if !(t.kind == tkNewline || t.kind == tkEOF || t.kind == tkDedent || (t.kind == tkOp && t.text == ";")) {
				p.fail()
			}
		})
		if !ok {
			end := p.lineEnd(startIdx)
			fb := &stmt{kind: stExpr, start: p.toks[startIdx].start, exprs: p.fallbackScan(startIdx, end)}
			fb.end = fb.start
			out = append(out, fb)
			p.i = end
			p.skipToNewline()
			return out
		}
		out = append(out, st)
		if p.acceptOp(";") {
			if p.cur().kind == tkNewline || p.cur().kind == tkEOF {
				break
			}
			continue
		}
		break
	}
	if p.cur().kind == tkNewline {
		p.i++
	}
	return out
}

var augOps = map[string]bool{"+=": true, "-=": true, "*=": true, "/=": true, "//=": true, "%=": true, "**=": true, ">>=": true, "<<=": true, "&=": true, "|=": true, "^=": true, "@=": true}

func (p *parser) parseSimple() *stmt {
	t := p.cur()
	st := &stmt{kind: stExpr, start: t.start}
	if t.kind == tkName {
		switch t.text {
		case "import":
			p.parseImport(st)
			st.end = p.prevEnd()
			return st
		case "from":
			p.parseFrom(st)
			st.end = p.prevEnd()
			return st
		case "pass", "break", "continue":
			p.i++
			st.kind = stOther
			st.end = p.prevEnd()
			return st
		case "global", "nonlocal":
			p.i++
			st.kind = stOther
			for p.cur().kind == tkName {
				p.i++
				if !p.acceptOp(",") {
					break
				}
			}
			st.end = p.prevEnd()
			return st
		case "return":
			p.i++
			st.kind = stOther
			if p.startsExpr() {
				st.exprs = p.parseStarList()
			}
			st.end = p.prevEnd()
			return st
		case "raise":
			p.i++
			st.kind = stOther
			if p.startsExpr() {
				st.exprs = append(st.exprs, p.parseTest())
				if p.acceptName("from") {
					st.exprs = append(st.exprs, p.parseTest())
				} else if p.acceptOp(",") {
					st.exprs = append(st.exprs, p.parseTest())
				}
			}
			st.end = p.prevEnd()
			return st
		case "assert":
			p.i++
			st.kind = stOther
			st.exprs = append(st.exprs, p.parseTest())
			if p.acceptOp(",") {
				st.exprs = append(st.exprs, p.parseTest())
			}
			st.end = p.prevEnd()
			return st
		case "del":
			p.i++
			st.kind = stOther
			st.exprs = p.parseStarList()
			st.end = p.prevEnd()
			return st
		}
	}
	first := p.parseStarOrYield()
	switch {
	case p.isOp("="):
		st.kind = stAssign
		st.targets = []*expr{first}
		for p.acceptOp("=") {
			rhs := p.parseStarOrYield()
			if p.isOp("=") {
				st.targets = append(st.targets, rhs)
			} else {
				st.value = rhs
			}
		}
	case p.cur().kind == tkOp && augOps[p.cur().text]:
		p.i++
		st.kind = stAug
		st.targets = []*expr{first}
		st.value = p.parseStarOrYield()
	case p.isOp(":") && first.kind != eSeq:
		p.i++
		st.exprs = append(st.exprs, p.parseTest()) // annotation
		st.kind = stAssign
		st.targets = []*expr{first}
		if p.acceptOp("=") {
			st.value = p.parseStarOrYield()
		} else {
			st.kind = stOther
		}
	default:
		st.kind = stExpr
		st.value = first
		if first.kind == eStr {
			st.kind = stDocString
		}
	}
	st.end = p.prevEnd()
	return st
}

func (p *parser) parseStarOrYield() *expr {
	if p.isName("yield") {
		return p.parseYield()
	}
	start := p.cur().start
	items := p.parseStarList()
	if len(items) == 1 && !(p.i > 0 && p.toks[p.i-1].kind == tkOp && p.toks[p.i-1].text == ",") {
		return items[0]
	}
	n := p.mk(eSeq, start)
	n.s, n.kids = "tuple", items
	return n
}

func (p *parser) parseDotted() string {
	if p.cur().kind != tkName || keywords[p.cur().text] {
		p.fail()
	}
	s := p.cur().text
	p.i++
	for p.isOp(".") && p.peek(1).kind == tkName {
		s += "." + p.peek(1).text
		p.i += 2
	}
	return s
}

func (p *parser) parseImport(st *stmt) {
	st.kind = stImport
	p.i++
	for {
		pos := p.cur().start
		path := p.parseDotted()
		spec := importSpec{path: path, pos: pos}
		if p.acceptName("as") {
			if p.cur().kind != tkName {
				p.fail()
			}
			spec.alias = p.cur().text
			spec.bind = spec.alias
			p.i++
		} else {
			// "import a.b.c" binds the first component
			spec.bind = path
			for i := 0; i < len(path); i++ {
				if path[i] == '.' {
					spec.bind = path[:i]
					break
				}
			}
		}
		st.imports = append(st.imports, spec)
		if !p.acceptOp(",") {
			return
		}
	}
}

func (p *parser) parseFrom(st *stmt) {
	st.kind = stImport
	p.i++
	dots := ""
	for p.isOp(".") || p.isOp("...") {
		dots += p.cur().text
		p.i++
	}
	mod := ""
	if !p.isName("import") {
		mod = p.parseDotted()
	}
	if dots == "" && mod == "" {
		p.fail()
	}
	p.expectName("import")
	base := dots + mod
	join := func(name string) string {
		if mod == "" {
			return dots + name
		}
		return base + "." + name
	}
	if p.isOp("*") {
		pos := p.cur().start
		p.i++
		st.imports = append(st.imports, importSpec{path: base + ".*", star: true, from: true, pos: pos})
		return
	}
	paren := p.acceptOp("(")
	for {
		if paren && p.isOp(")") {
			break
		}
		if p.cur().kind != tkName || keywords[p.cur().text] {
			p.fail()
		}
		pos := p.cur().start
		name := p.cur().text
		p.i++
		spec := importSpec{path: join(name), bind: name, from: true, pos: pos}
		if p.acceptName("as") {
			if p.cur().kind != tkName {
				p.fail()
			}
			spec.alias = p.cur().text
			spec.bind = spec.alias
			p.i++
		}
		st.imports = append(st.imports, spec)
		if !p.acceptOp(",") {
			break
		}
	}
	if paren {
		p.expectOp(")")
	}
}

// fallbackScan looks for call expressions in the tokens [lo, hi) of a
// statement that did not parse, so that malformed lines still yield calls.
func (p *parser) fallbackScan(lo, hi int) []*expr {
	var out []*expr
	if lo < 0 {
		lo = 0
	}
	save := p.i
	defer func() { p.i = save }()
	budget := 0
	for j := lo; j < hi && j < len(p.toks); {
		if budget > maxFallbackSteps {
			break
		}
		budget++
		t := &p.toks[j]
		if t.kind == tkName && !keywords[t.text] && !(j > lo && p.toks[j-1].kind == tkOp && p.toks[j-1].text == ".") {
			k := j + 1
			for k+1 < hi && p.toks[k].kind == tkOp && p.toks[k].text == "." && p.toks[k+1].kind == tkName {
				k += 2
			}
			if k < hi && p.toks[k].kind == tkOp && p.toks[k].text == "(" {
				p.i = j
				var e *expr
				savedDepth := p.depth
				p.depth = 0
				ok := p.try(func() { e = p.parsePrimary() })
				p.depth = savedDepth
				budget += p.i - j
				if ok && e != nil && p.i > j {
					out = append(out, e)
					j = p.i
					continue
				}
			}
		}
		j++
	}
	return out
}
