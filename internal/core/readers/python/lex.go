package python

import "context"

// lex.go: a comment- and string-aware tokenizer for Python source.
//
// Provenance: the idea (a token stream that never builds a tree, comments and
// strings consumed as single tokens) follows the spike C tokenizer in
// the stage 02 parser spike, c-tokenizer/lex.go (removed); the code is new
// because Python needs layout tokens (INDENT, DEDENT, NEWLINE), string prefixes,
// triple quotes and f-string holes.

type tokKind uint8

const (
	tkEOF tokKind = iota
	tkNewline
	tkIndent
	tkDedent
	tkName
	tkNumber
	tkString
	tkOp
	tkError
)

// String flags.
const (
	sfRaw = 1 << iota
	sfBytes
	sfF
)

type token struct {
	kind       tokKind
	start, end int
	text       string // names, numbers and operators
	str        *strTok
}

// hole is one replacement field of an f-string.
type hole struct {
	open, close int  // offsets of the '{' and of the matching '}'
	start, end  int  // the expression text span
	plain       bool // no conversion, no format spec, no '=' specifier
	top         bool // not nested inside the format spec of another hole
}

type strTok struct {
	flags              int
	bodyStart, bodyEnd int
	holes              []hole
	closed             bool
}

type lexer struct {
	src        string
	pos, end   int
	toks       []token
	depth      int
	indents    []int
	atLine     bool
	lineHasTok bool
	nested     bool
	ctx        context.Context
	err        error
}

const maxIndentLevels = 1000

// lex tokenizes src[start:end]. With nested set it lexes an expression inside
// an f-string hole: no layout tokens are produced.
func lex(ctx context.Context, src string, start, end int, nested bool) ([]token, error) {
	l := &lexer{src: src, pos: start, end: end, nested: nested, ctx: ctx, atLine: !nested, indents: []int{0}}
	if nested {
		l.depth = 1
	}
	if !nested && l.end-l.pos >= 3 && src[l.pos:l.pos+3] == "\xef\xbb\xbf" {
		l.pos += 3
	}
	l.run()
	if l.err != nil {
		return nil, l.err
	}
	if !nested {
		if l.lineHasTok {
			l.add(tkNewline, l.end, l.end, "")
		}
		for len(l.indents) > 1 {
			l.indents = l.indents[:len(l.indents)-1]
			l.add(tkDedent, l.end, l.end, "")
		}
	}
	l.add(tkEOF, l.end, l.end, "")
	return l.toks, nil
}

func (l *lexer) add(k tokKind, s, e int, text string) *token {
	l.toks = append(l.toks, token{kind: k, start: s, end: e, text: text})
	return &l.toks[len(l.toks)-1]
}

func (l *lexer) at(i int) byte {
	if i >= 0 && i < l.end {
		return l.src[i]
	}
	return 0
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 0x80 || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
func isIdentChar(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }
func isDigit(c byte) bool     { return c >= '0' && c <= '9' }

func (l *lexer) run() {
	count := 0
	for l.pos < l.end {
		if count++; count&0x3fff == 0 && l.ctx != nil {
			if err := l.ctx.Err(); err != nil {
				l.err = err
				return
			}
		}
		if l.atLine && l.depth == 0 && !l.nested {
			if !l.lineStart() {
				continue
			}
		}
		c := l.src[l.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\f':
			l.pos++
		case c == '\\':
			if n := l.newlineLen(l.pos + 1); n > 0 {
				l.pos += 1 + n
			} else {
				l.add(tkError, l.pos, l.pos+1, "")
				l.lineHasTok = true
				l.pos++
			}
		case c == '#':
			for l.pos < l.end && l.src[l.pos] != '\n' && l.src[l.pos] != '\r' {
				l.pos++
			}
		case c == '\n' || c == '\r':
			l.newline()
		case isIdentStart(c):
			l.name()
		case isDigit(c) || (c == '.' && isDigit(l.at(l.pos+1))):
			l.number()
		case c == '"' || c == '\'':
			l.str(l.pos, l.pos, 0)
		default:
			l.op()
		}
	}
}

// newlineLen returns the length of the line terminator at i, or 0.
func (l *lexer) newlineLen(i int) int {
	switch l.at(i) {
	case '\n':
		return 1
	case '\r':
		if l.at(i+1) == '\n' {
			return 2
		}
		return 1
	}
	return 0
}

// lineStart handles the indentation of a new logical line. It returns false
// when the line was blank or a comment (the position then moved on).
func (l *lexer) lineStart() bool {
	i := l.pos
	col := 0
loop:
	for i < l.end {
		switch l.src[i] {
		case ' ':
			col++
		case '\t':
			col = (col/8 + 1) * 8
		case '\f':
			col = 0
		default:
			break loop
		}
		i++
	}
	if i >= l.end {
		l.pos = i
		return false
	}
	c := l.src[i]
	if c == '\n' || c == '\r' || c == '#' {
		// blank or comment-only line: no layout tokens
		for i < l.end && l.src[i] != '\n' && l.src[i] != '\r' {
			i++
		}
		i += l.newlineLen(i)
		l.pos = i
		return false
	}
	l.pos = i
	l.atLine = false
	top := l.indents[len(l.indents)-1]
	switch {
	case col > top:
		if len(l.indents) < maxIndentLevels {
			l.indents = append(l.indents, col)
			l.add(tkIndent, i, i, "")
		}
	case col < top:
		for len(l.indents) > 1 && col < l.indents[len(l.indents)-1] {
			l.indents = l.indents[:len(l.indents)-1]
			l.add(tkDedent, i, i, "")
		}
		if col > l.indents[len(l.indents)-1] && len(l.indents) < maxIndentLevels {
			l.indents = append(l.indents, col) // lenient: inconsistent dedent
		}
	}
	return true
}

func (l *lexer) newline() {
	s := l.pos
	l.pos += l.newlineLen(l.pos)
	if l.depth > 0 && !l.nested && l.resync() {
		l.depth = 0
	}
	if l.depth == 0 && !l.nested {
		if l.lineHasTok {
			l.add(tkNewline, s, l.pos, "")
			l.lineHasTok = false
		}
		l.atLine = true
	}
}

// resync reports whether the line that starts at l.pos begins at column 0 with
// a statement keyword that cannot continue a bracketed expression. Real files
// with an unbalanced bracket would otherwise swallow the rest of the file.
func (l *lexer) resync() bool {
	for _, kw := range []string{"def ", "class ", "import "} {
		if l.pos+len(kw) <= l.end && l.src[l.pos:l.pos+len(kw)] == kw {
			return true
		}
	}
	return false
}

func (l *lexer) name() {
	s := l.pos
	i := s
	for i < l.end && isIdentChar(l.src[i]) {
		i++
	}
	if i-s <= 2 && i < l.end && (l.src[i] == '"' || l.src[i] == '\'') {
		if flags, ok := stringPrefix(l.src[s:i]); ok {
			l.str(s, i, flags) // i is the offset of the opening quote
			return
		}
	}
	l.pos = i
	l.lineHasTok = true
	l.add(tkName, s, i, l.src[s:i])
}

func stringPrefix(p string) (int, bool) {
	flags := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case 'r', 'R':
			flags |= sfRaw
		case 'b', 'B':
			flags |= sfBytes
		case 'f', 'F':
			flags |= sfF
		case 'u', 'U':
		default:
			return 0, false
		}
	}
	if flags&sfBytes != 0 && flags&sfF != 0 {
		return 0, false
	}
	if len(p) == 2 && (p[0] == p[1] || p[0] == 'u' || p[0] == 'U' || p[1] == 'u' || p[1] == 'U') {
		return 0, false
	}
	return flags, true
}

func (l *lexer) number() {
	s := l.pos
	i := s
	hex := l.at(i) == '0' && (l.at(i+1) == 'x' || l.at(i+1) == 'X')
	for i < l.end {
		c := l.src[i]
		switch {
		case isIdentChar(c) && c < 0x80, c == '.':
			i++
		case (c == '+' || c == '-') && !hex && i > s && (l.src[i-1] == 'e' || l.src[i-1] == 'E'):
			i++
		default:
			goto done
		}
	}
done:
	l.pos = i
	l.lineHasTok = true
	l.add(tkNumber, s, i, l.src[s:i])
}

var ops3 = []string{"**=", "//=", ">>=", "<<=", "..."}
var ops2 = []string{"**", "//", ">>", "<<", "<=", ">=", "==", "!=", "->", ":=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@=", "<>"}

func (l *lexer) op() {
	s := l.pos
	c := l.src[s]
	l.lineHasTok = true
	if s+3 <= l.end {
		for _, o := range ops3 {
			if l.src[s:s+3] == o {
				l.pos += 3
				l.add(tkOp, s, l.pos, o)
				return
			}
		}
	}
	if s+2 <= l.end {
		for _, o := range ops2 {
			if l.src[s:s+2] == o {
				l.pos += 2
				l.add(tkOp, s, l.pos, o)
				return
			}
		}
	}
	l.pos++
	switch c {
	case '(', '[', '{':
		l.depth++
	case ')', ']', '}':
		if l.depth > 0 && !(l.nested && l.depth == 1) {
			l.depth--
		}
	case '+', '-', '*', '/', '%', '@', '&', '|', '^', '~', '<', '>', '=', ',', ':', ';', '.':
	default:
		l.add(tkError, s, l.pos, "")
		return
	}
	l.add(tkOp, s, l.pos, l.src[s:l.pos])
}

// str lexes a string whose prefix starts at tokStart and whose opening quote
// is at qpos.
func (l *lexer) str(tokStart, qpos, flags int) {
	q := l.src[qpos]
	triple := l.at(qpos+1) == q && l.at(qpos+2) == q
	bodyStart := qpos + 1
	if triple {
		bodyStart = qpos + 3
	}
	raw := flags&sfRaw != 0
	var (
		bodyEnd, tokEnd int
		closed          bool
		holes           []hole
	)
	done := false
	if flags&sfF != 0 {
		var ok bool
		bodyEnd, tokEnd, closed, holes, ok = l.scanF(bodyStart, q, triple, raw)
		done = ok
	}
	if !done {
		holes = nil
		bodyEnd, tokEnd, closed = l.scanPlain(bodyStart, q, triple)
	}
	l.pos = tokEnd
	l.lineHasTok = true
	t := l.add(tkString, tokStart, tokEnd, "")
	t.str = &strTok{flags: flags, bodyStart: bodyStart, bodyEnd: bodyEnd, holes: holes, closed: closed}
}

func (l *lexer) skipEscaped(i int) int {
	// i is at a backslash
	if l.at(i+1) == '\r' && l.at(i+2) == '\n' {
		return i + 3
	}
	return i + 2
}

func (l *lexer) scanPlain(i int, q byte, triple bool) (bodyEnd, tokEnd int, closed bool) {
	for i < l.end {
		c := l.src[i]
		switch {
		case c == '\\':
			i = l.skipEscaped(i)
		case c == q:
			if !triple {
				return i, i + 1, true
			}
			if l.at(i+1) == q && l.at(i+2) == q {
				return i, i + 3, true
			}
			i++
		case (c == '\n' || c == '\r') && !triple:
			return i, i, false
		default:
			i++
		}
	}
	if i > l.end {
		i = l.end
	}
	return i, i, false
}

// scanF scans an f-string body with replacement fields. ok is false when the
// holes could not be matched; the caller then rescans it as a plain string.
func (l *lexer) scanF(i int, q byte, triple, raw bool) (bodyEnd, tokEnd int, closed bool, holes []hole, ok bool) {
	for i < l.end {
		c := l.src[i]
		switch {
		case c == '\\':
			i = l.skipEscaped(i)
		case c == q:
			if !triple {
				return i, i + 1, true, holes, true
			}
			if l.at(i+1) == q && l.at(i+2) == q {
				return i, i + 3, true, holes, true
			}
			i++
		case (c == '\n' || c == '\r') && !triple:
			return i, i, false, holes, true
		case c == '{':
			if l.at(i+1) == '{' {
				i += 2
				continue
			}
			next, hs, good := l.scanHole(i, q, triple, true, 0)
			if !good {
				return 0, 0, false, nil, false
			}
			holes = append(holes, hs...)
			i = next
		default:
			i++
		}
	}
	if i > l.end {
		i = l.end
	}
	return i, i, false, holes, true
}

const maxHoleNesting = 8

// scanHole scans one replacement field starting at the '{' at open. It returns
// the offset after the closing '}' and the holes found (this one first).
func (l *lexer) scanHole(open int, q byte, triple, top bool, nest int) (int, []hole, bool) {
	if nest > maxHoleNesting {
		return 0, nil, false
	}
	h := hole{open: open, start: open + 1, plain: true, top: top}
	var inner []hole
	i := open + 1
	depth := 0
	exprEnd := -1
	setEnd := func(e int) {
		if exprEnd < 0 {
			exprEnd = e
		}
	}
	for i < l.end {
		c := l.src[i]
		switch c {
		case '(', '[', '{':
			depth++
			i++
		case ')', ']':
			depth--
			if depth < 0 {
				return 0, nil, false
			}
			i++
		case '}':
			if depth == 0 {
				setEnd(i)
				h.end, h.close = exprEnd, i
				return i + 1, append([]hole{h}, inner...), true
			}
			depth--
			i++
		case '\'', '"':
			j, good := l.skipNestedString(i)
			if !good {
				return 0, nil, false
			}
			i = j
		case '#':
			// a comment inside a multi-line replacement field (Python 3.12)
			if exprEnd < 0 {
				for i < l.end && l.src[i] != '\n' && l.src[i] != '\r' {
					i++
				}
			} else {
				i++
			}
		case '!':
			if depth == 0 && l.at(i+1) != '=' {
				setEnd(i)
				h.plain = false
			}
			i++
		case '=':
			if depth == 0 && exprEnd < 0 {
				j := i + 1
				for j < l.end && (l.src[j] == ' ' || l.src[j] == '\t') {
					j++
				}
				prev := l.at(i - 1)
				if l.at(i+1) != '=' && prev != '=' && prev != '!' && prev != '<' && prev != '>' &&
					(l.at(j) == '}' || l.at(j) == '!' || l.at(j) == ':') {
					setEnd(i)
					h.plain = false
				}
			}
			if l.at(i+1) == '=' {
				i++
			}
			i++
		case ':':
			if depth == 0 {
				setEnd(i)
				h.plain = false
				i++
				// format spec: may contain nested replacement fields
				for i < l.end {
					d := l.src[i]
					if d == '}' {
						h.end, h.close = exprEnd, i
						return i + 1, append([]hole{h}, inner...), true
					}
					if d == '{' {
						next, hs, good := l.scanHole(i, q, triple, false, nest+1)
						if !good {
							return 0, nil, false
						}
						inner = append(inner, hs...)
						i = next
						continue
					}
					i++
				}
				return 0, nil, false
			}
			i++
		default:
			i++
		}
	}
	return 0, nil, false
}

// skipNestedString skips a string literal that starts at i inside a hole.
func (l *lexer) skipNestedString(i int) (int, bool) {
	q := l.src[i]
	triple := l.at(i+1) == q && l.at(i+2) == q
	start := i + 1
	if triple {
		start = i + 3
	}
	_, end, closed := l.scanPlain(start, q, triple)
	return end, closed
}
