package java

import (
	"strconv"
	"strings"
)

// fx is a small expression tree used only for constant folding. The tree
// extractor and the tokenizer fallback both build it, so folding behaves the
// same in every build.
type fxKind uint8

const (
	fxOther fxKind = iota
	fxStr
	fxChar
	fxInt
	fxBool
	fxRef // a (possibly qualified) name
	fxBin // l op r, op is one of + - *
	fxNeg // unary minus
)

type fx struct {
	kind fxKind
	s    string // decoded text (fxStr, fxChar), "true"/"false" (fxBool)
	n    int64  // fxInt
	ref  []string
	op   byte
	l, r *fx
}

type fvKind uint8

const (
	vStr fvKind = iota
	vChar
	vInt
	vBool
)

// fval is a folded value.
type fval struct {
	kind fvKind
	s    string
	n    int64
}

func (v fval) text() string {
	if v.kind == vInt {
		return strconv.FormatInt(v.n, 10)
	}
	return v.s
}

const maxFoldDepth = 40

// lookupFunc resolves a name to a folded constant value and the provenance
// entries that explain it, such as "const MODE at Ciphers.java:10" (the
// constant itself first, then the constants its own initializer used).
type lookupFunc func(ref []string) (fval, []string, bool)

// fold evaluates x. Every constant it consumed is appended to used (without
// duplicates). It never guesses: any part it cannot evaluate fails the whole
// expression.
func fold(x *fx, lookup lookupFunc, used *[]string, depth int) (fval, bool) {
	if x == nil || depth > maxFoldDepth {
		return fval{}, false
	}
	switch x.kind {
	case fxStr:
		return fval{kind: vStr, s: x.s}, true
	case fxChar:
		return fval{kind: vChar, s: x.s}, true
	case fxInt:
		return fval{kind: vInt, n: x.n}, true
	case fxBool:
		return fval{kind: vBool, s: x.s}, true
	case fxRef:
		if lookup == nil {
			return fval{}, false
		}
		v, prov, ok := lookup(x.ref)
		if !ok {
			return fval{}, false
		}
		for _, p := range prov {
			addUsed(used, p)
		}
		return v, true
	case fxNeg:
		v, ok := fold(x.l, lookup, used, depth+1)
		if !ok || v.kind != vInt {
			return fval{}, false
		}
		return fval{kind: vInt, n: -v.n}, true
	case fxBin:
		l, ok := fold(x.l, lookup, used, depth+1)
		if !ok {
			return fval{}, false
		}
		r, ok := fold(x.r, lookup, used, depth+1)
		if !ok {
			return fval{}, false
		}
		switch x.op {
		case '+':
			if l.kind == vStr || r.kind == vStr {
				return fval{kind: vStr, s: l.text() + r.text()}, true
			}
			if l.kind == vInt && r.kind == vInt {
				return intResult(l.n + r.n)
			}
		case '-':
			if l.kind == vInt && r.kind == vInt {
				return intResult(l.n - r.n)
			}
		case '*':
			if l.kind == vInt && r.kind == vInt {
				return intResult(l.n * r.n)
			}
		}
	}
	return fval{}, false
}

// intResult keeps results inside the Java int range; anything else could be a
// long or an overflow and is left unfolded.
func intResult(n int64) (fval, bool) {
	if n < -1<<31 || n > 1<<31-1 {
		return fval{}, false
	}
	return fval{kind: vInt, n: n}, true
}

func addUsed(used *[]string, prov string) {
	if used == nil || prov == "" {
		return
	}
	for _, u := range *used {
		if u == prov {
			return
		}
	}
	*used = append(*used, prov)
}

// parseJavaInt parses a Java integer literal lexeme. Floating point literals
// and anything malformed report false.
func parseJavaInt(lex string) (int64, bool) {
	s := strings.ReplaceAll(lex, "_", "")
	s = strings.TrimSuffix(strings.TrimSuffix(s, "l"), "L")
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
