package python

import (
	"fmt"
	"strconv"
	"strings"
)

// fold.go: folding of pure literals. A value is folded only when every part is
// a literal of this file or a module/class constant that itself folded.
// Anything else stays unknown; nothing is guessed.

type fkind uint8

const (
	fStr   fkind = iota
	fBytes       // bytes literal, text kept as code points
	fInt
	fLit // float, complex, True, False, None: usable as a value, never folded further
)

type fval struct {
	kind fkind
	s    string // text (fStr, fBytes) or lexeme (fLit)
	n    int64
}

func (v fval) text() string {
	if v.kind == fInt {
		return strconv.FormatInt(v.n, 10)
	}
	return v.s
}

func (v fval) suffix() string {
	switch v.kind {
	case fInt:
		return " (number)"
	case fBytes:
		return " (bytes)"
	case fLit:
		return " (literal)"
	}
	return ""
}

// foldRec collects where a folded value came from.
type foldRec struct {
	consts []string // "const NAME at file:line" entries, in first-use order
}

func (r *foldRec) add(ss ...string) {
	for _, s := range ss {
		dup := false
		for _, x := range r.consts {
			if x == s {
				dup = true
				break
			}
		}
		if !dup {
			r.consts = append(r.consts, s)
		}
	}
}

const maxFoldString = 1 << 20

// fold evaluates e. ok is false when any part is not a known literal.
func (w *walker) fold(e *expr, sc *scope, rec *foldRec) (fval, bool) {
	switch e.kind {
	case eStr:
		return w.foldStr(e, sc, rec)
	case eNum:
		if n, ok := parseInt(e.s); ok {
			return fval{kind: fInt, n: n}, true
		}
		return fval{kind: fLit, s: e.s}, true
	case eConst:
		if e.s == "..." {
			return fval{}, false
		}
		return fval{kind: fLit, s: e.s}, true
	case eName, eAttr:
		if ce, name := w.constFor(e, sc); ce != nil {
			if !ce.ok {
				return fval{}, false
			}
			rec.add(fmt.Sprintf("const %s at %s:%d%s", name, w.f.Path, ce.line, ce.val.suffix()))
			rec.add(ce.deps...)
			return ce.val, true
		}
		return fval{}, false
	case eUnary:
		if e.s != "-" && e.s != "+" {
			return fval{}, false
		}
		v, ok := w.fold(e.a, sc, rec)
		if !ok || v.kind != fInt {
			return fval{}, false
		}
		if e.s == "-" {
			if v.n == -1<<63 {
				return fval{}, false
			}
			v.n = -v.n
		}
		return v, true
	case eBin:
		a, ok := w.fold(e.a, sc, rec)
		if !ok {
			return fval{}, false
		}
		b, ok := w.fold(e.b, sc, rec)
		if !ok {
			return fval{}, false
		}
		return foldBin(e.s, a, b)
	}
	return fval{}, false
}

func parseInt(lex string) (int64, bool) {
	s := strings.ReplaceAll(lex, "_", "")
	if len(s) > 1 && s[0] == '0' && s[1] >= '0' && s[1] <= '9' {
		return 0, false // legacy octal or malformed
	}
	n, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func foldBin(op string, a, b fval) (fval, bool) {
	if a.kind == fStr && b.kind == fStr && op == "+" || a.kind == fBytes && b.kind == fBytes && op == "+" {
		if len(a.s)+len(b.s) > maxFoldString {
			return fval{}, false
		}
		return fval{kind: a.kind, s: a.s + b.s}, true
	}
	if a.kind != fInt || b.kind != fInt {
		return fval{}, false
	}
	x, y := a.n, b.n
	const lim = 1 << 31
	small := x > -lim && x < lim && y > -lim && y < lim
	switch op {
	case "+":
		if small {
			return fval{kind: fInt, n: x + y}, true
		}
	case "-":
		if small {
			return fval{kind: fInt, n: x - y}, true
		}
	case "*":
		if small {
			return fval{kind: fInt, n: x * y}, true
		}
	case "//":
		if y != 0 && small {
			q := x / y
			if (x%y != 0) && ((x < 0) != (y < 0)) {
				q--
			}
			return fval{kind: fInt, n: q}, true
		}
	case "%":
		if y != 0 && small {
			r := x % y
			if r != 0 && ((r < 0) != (y < 0)) {
				r += y
			}
			return fval{kind: fInt, n: r}, true
		}
	case "<<":
		if y >= 0 && y < 62 && x >= 0 {
			if r := x << uint(y); r>>uint(y) == x && r >= 0 {
				return fval{kind: fInt, n: r}, true
			}
		}
	case ">>":
		if y >= 0 && y < 64 {
			return fval{kind: fInt, n: x >> uint(y)}, true
		}
	case "**":
		if y >= 0 && y < 63 && x >= 0 && x < lim {
			r := int64(1)
			for i := int64(0); i < y; i++ {
				if x != 0 && r > (1<<62)/x {
					return fval{}, false
				}
				r *= x
			}
			return fval{kind: fInt, n: r}, true
		}
	case "|":
		return fval{kind: fInt, n: x | y}, true
	case "&":
		return fval{kind: fInt, n: x & y}, true
	case "^":
		return fval{kind: fInt, n: x ^ y}, true
	}
	return fval{}, false
}

func (w *walker) foldStr(e *expr, sc *scope, rec *foldRec) (fval, bool) {
	se := e.str
	var b strings.Builder
	for _, p := range se.parts {
		if !p.isHole {
			b.WriteString(p.lit)
			continue
		}
		if !p.plain || p.unknown || p.hole == nil {
			return fval{}, false
		}
		v, ok := w.fold(p.hole, sc, rec)
		if !ok || (v.kind != fStr && v.kind != fInt) {
			return fval{}, false
		}
		b.WriteString(v.text())
	}
	if b.Len() > maxFoldString {
		return fval{}, false
	}
	k := fStr
	if se.isBytes {
		k = fBytes
	}
	return fval{kind: k, s: b.String()}, true
}

// literalText returns the text of a string expression that has no holes.
func literalText(e *expr) (string, bool) {
	if e.kind != eStr {
		return "", false
	}
	var b strings.Builder
	for _, p := range e.str.parts {
		if p.isHole {
			return "", false
		}
		b.WriteString(p.lit)
	}
	return b.String(), true
}

// provenance renders where a folded value came from.
func (w *walker) provenance(e *expr, rec *foldRec) string {
	line, _ := w.li.Position(e.start)
	here := fmt.Sprintf("%s:%d", w.f.Path, line)
	if len(rec.consts) == 0 {
		return "folded literals at " + here
	}
	return "folded at " + here + " from " + strings.Join(rec.consts, "; ")
}
