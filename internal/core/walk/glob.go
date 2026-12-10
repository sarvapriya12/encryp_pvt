package walk

// A glob segment (the text between slashes) is compiled to tokens once and
// matched with the usual two-pointer algorithm, so matching is O(len(pattern) *
// len(text)) in the worst case and never exponential, whatever the input.

type tokKind uint8

const (
	tLit   tokKind = iota // one literal byte
	tAny                  // ?
	tStar                 // * (consecutive stars collapse into one)
	tClass                // [...]
)

type tok struct {
	kind  tokKind
	b     byte
	class *charClass
}

type charClass struct {
	negate bool
	bytes  [256]bool // true when the byte is a member (before negation)
}

// compileSegment compiles one glob segment. ok is false when git's wildmatch
// would abort the match for every input (unterminated "[", unknown POSIX class
// name, trailing backslash), so the rule can never match.
func compileSegment(p string) (toks []tok, ok bool) {
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch c {
		case '*':
			if n := len(toks); n > 0 && toks[n-1].kind == tStar {
				continue
			}
			toks = append(toks, tok{kind: tStar})
		case '?':
			toks = append(toks, tok{kind: tAny})
		case '\\':
			i++
			if i >= len(p) {
				return nil, false
			}
			toks = append(toks, tok{kind: tLit, b: p[i]})
		case '[':
			cl, next, good := compileClass(p, i)
			if !good {
				return nil, false
			}
			toks = append(toks, tok{kind: tClass, class: cl})
			i = next
		default:
			toks = append(toks, tok{kind: tLit, b: c})
		}
	}
	return toks, true
}

// compileClass parses the bracket expression starting at p[i] == '['. It
// follows git's wildmatch.c. next is the index of the closing ']'.
func compileClass(p string, i int) (cl *charClass, next int, ok bool) {
	cl = &charClass{}
	i++ // past '['
	if i < len(p) && (p[i] == '!' || p[i] == '^') {
		cl.negate = true
		i++
	}
	var prev int = -1 // previous class member (-1 none), for ranges
	first := true
	for {
		if i >= len(p) {
			return nil, 0, false
		}
		c := p[i]
		if c == ']' && !first {
			return cl, i, true
		}
		first = false
		switch {
		case c == '\\':
			i++
			if i >= len(p) {
				return nil, 0, false
			}
			cl.bytes[p[i]] = true
			prev = int(p[i])
		case c == '-' && prev >= 0 && i+1 < len(p) && p[i+1] != ']':
			i++
			hi := p[i]
			if hi == '\\' {
				i++
				if i >= len(p) {
					return nil, 0, false
				}
				hi = p[i]
			}
			for b := prev; b <= int(hi); b++ {
				cl.bytes[b] = true
			}
			prev = -1
		case c == '[' && i+1 < len(p) && p[i+1] == ':':
			j := i + 2
			for j < len(p) && p[j] != ']' {
				j++
			}
			if j >= len(p) {
				return nil, 0, false
			}
			if j-1 <= i+1 || p[j-1] != ':' {
				// no ":]" so "[" is an ordinary member
				cl.bytes['['] = true
				prev = '['
				break
			}
			if !addPosixClass(cl, p[i+2:j-1]) {
				return nil, 0, false
			}
			i = j
			prev = -1
		default:
			cl.bytes[c] = true
			prev = int(c)
		}
		i++
	}
}

func addPosixClass(cl *charClass, name string) bool {
	var f func(b byte) bool
	switch name {
	case "alnum":
		f = func(b byte) bool { return isAlpha(b) || isDigit(b) }
	case "alpha":
		f = isAlpha
	case "blank":
		f = func(b byte) bool { return b == ' ' || b == '\t' }
	case "cntrl":
		f = func(b byte) bool { return b < 32 || b == 127 }
	case "digit":
		f = isDigit
	case "graph":
		f = func(b byte) bool { return b > 32 && b < 127 }
	case "lower":
		f = func(b byte) bool { return b >= 'a' && b <= 'z' }
	case "print":
		f = func(b byte) bool { return b >= 32 && b < 127 }
	case "punct":
		f = func(b byte) bool { return b > 32 && b < 127 && !isAlpha(b) && !isDigit(b) }
	case "space":
		f = func(b byte) bool { return b == ' ' || (b >= 9 && b <= 13) }
	case "upper":
		f = func(b byte) bool { return b >= 'A' && b <= 'Z' }
	case "xdigit":
		f = func(b byte) bool { return isDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') }
	default:
		return false
	}
	for b := 0; b < 256; b++ {
		if f(byte(b)) {
			cl.bytes[b] = true
		}
	}
	return true
}

func isAlpha(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func (t *tok) matchesByte(c byte) bool {
	switch t.kind {
	case tLit:
		return t.b == c
	case tAny:
		return true
	case tClass:
		return t.class.bytes[c] != t.class.negate
	}
	return false
}

// matchTokens reports whether the whole of s matches toks. s has no "/".
func matchTokens(toks []tok, s string) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(toks) && toks[pi].kind == tStar:
			star, mark = pi, si
			pi++
		case pi < len(toks) && toks[pi].kind != tStar && toks[pi].matchesByte(s[si]):
			pi++
			si++
		case star >= 0:
			mark++
			si = mark
			pi = star + 1
		default:
			return false
		}
	}
	for pi < len(toks) && toks[pi].kind == tStar {
		pi++
	}
	return pi == len(toks)
}
