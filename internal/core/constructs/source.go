package constructs

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"encrypinv/internal/core/lang"
)

// source is a file reduced to what fingerprints look at: the code with comments
// and string contents blanked (same length, same lines), the string literals,
// the numbers, and the function and loop blocks.
type source struct {
	code    string
	lines   []int // offset of each line start
	strs    []literal
	numbers []number
	funcs   []block
	loops   []block
}

type literal struct {
	value string
	off   int
}

type number struct {
	value    uint64
	off, end int
}

type block struct {
	name       string
	nameOff    int
	start, end int
}

func read(content []byte, langID string) *source {
	syn := lang.SyntaxFacts(langID)
	s := &source{}
	s.strip(content, syn)
	s.lines = []int{0}
	for i := 0; i < len(s.code); i++ {
		if s.code[i] == '\n' {
			s.lines = append(s.lines, i+1)
		}
	}
	s.scanNumbers()
	if syn.IndentBlocks {
		s.indentBlocks()
	} else {
		s.braceBlocks(syn)
	}
	return s
}

// position gives the 1-based line and column of an offset.
func (s *source) position(off int) (int, int) {
	i := sort.SearchInts(s.lines, off+1) - 1
	return i + 1, off - s.lines[i] + 1
}

// function is the innermost function around an offset.
func (s *source) function(off int) (block, bool) {
	var best block
	found := false
	for _, f := range s.funcs {
		if off >= f.nameOff && off < f.end && (!found || f.end-f.nameOff < best.end-best.nameOff) {
			best, found = f, true
		}
	}
	return best, found
}

// strip blanks comments and the inside of string and character literals.
func (s *source) strip(content []byte, syn lang.Syntax) {
	out := make([]byte, len(content))
	copy(out, content)
	blank := func(from, to int) {
		for i := from; i < to && i < len(out); i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	hash := syn.HashTripleSingle
	n := len(content)
	for i := 0; i < n; i++ {
		c := content[i]
		switch {
		case hash && c == '#', !hash && c == '/' && i+1 < n && content[i+1] == '/':
			j := i
			for j < n && content[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j - 1
		case !hash && c == '/' && i+1 < n && content[i+1] == '*':
			j := i + 2
			for j+1 < n && !(content[j] == '*' && content[j+1] == '/') {
				j++
			}
			j = min(j+2, n)
			blank(i, j)
			i = j - 1
		case c == '"' || c == '\'' || (c == '`' && syn.BacktickString):
			if c == '\'' {
				if syn.DigitSeparator && i > 0 && i+1 < n && isHex(content[i-1]) && isHex(content[i+1]) {
					continue // a digit separator
				}
				if syn.RustLifetime && !(i+2 < n && (content[i+1] == '\\' || content[i+2] == '\'')) {
					continue // a lifetime
				}
			}
			quote := 1
			if c == '"' || (hash && c == '\'') {
				if i+2 < n && content[i+1] == c && content[i+2] == c {
					quote = 3
				}
			}
			verbatim := syn.VerbatimAt && i > 0 && content[i-1] == '@'
			multiline := quote == 3 || c == '`' || verbatim
			j := i + quote
			for j < n {
				if content[j] == '\\' && c != '`' && !verbatim {
					j += 2
					continue
				}
				if content[j] == c {
					if quote == 1 {
						break
					}
					if j+2 < n && content[j+1] == c && content[j+2] == c {
						break
					}
				}
				if content[j] == '\n' && !multiline {
					break
				}
				j++
			}
			from := min(i+quote, n)
			j = max(min(j, n), from)
			s.strs = append(s.strs, literal{value: string(content[from:j]), off: i})
			blank(from, j)
			i = j + quote - 1
			if j < n && content[j] == '\n' {
				i = j
			}
		}
	}
	s.code = string(out)
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

var numberRE = regexp.MustCompile(`\b(?:0[xX][0-9a-fA-F][0-9a-fA-F_']*|[0-9][0-9_']*)`)

func (s *source) scanNumbers() {
	for _, m := range numberRE.FindAllStringIndex(s.code, -1) {
		from, to := m[0], m[1]
		if from > 0 && s.code[from-1] == '.' || to+1 < len(s.code) && s.code[to] == '.' && s.code[to+1] >= '0' && s.code[to+1] <= '9' {
			continue // part of a decimal fraction
		}
		text := strings.NewReplacer("_", "", "'", "").Replace(s.code[from:to])
		base := 10
		if len(text) > 2 && (text[1] == 'x' || text[1] == 'X') {
			text, base = text[2:], 16
		}
		v, err := strconv.ParseUint(text, base, 64)
		if err != nil {
			continue
		}
		// a signed 32-bit spelling of a constant, as some languages need
		if k := lastNonSpace(s.code, from); k >= 0 && s.code[k] == '-' && v > 0xffff && v <= 0x80000000 {
			if p := lastNonSpace(s.code, k); p < 0 || strings.IndexByte(",([{=:", s.code[p]) >= 0 {
				v = 1<<32 - v
			}
		}
		s.numbers = append(s.numbers, number{value: v, off: from, end: to})
	}
}

func lastNonSpace(s string, before int) int {
	i := before - 1
	for i >= 0 && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i--
	}
	return i
}

var (
	controlRE    = regexp.MustCompile(`^\s*(?:\}\s*)?(?:if|for|while|switch|catch|else|do|try|return|synchronized|using|lock|foreach|match|loop|unsafe|case|finally)\b`)
	annotationRE = regexp.MustCompile(`@\w+(?:\([^()]*\))?`)
	headerNameRE = regexp.MustCompile(`([A-Za-z_]\w*)\s*(?:<[^<>()]*>|\[[^\[\]()]*\])?\s*\(`)
	assignedRE   = regexp.MustCompile(`([A-Za-z_]\w*)\s*[:=]\s*(?:async\s*)?(?:function\b|\()`)
	loopLineRE   = regexp.MustCompile(`^\s*(?:\}\s*)?(?:for|while|do)\b`)
	keywordRE    = regexp.MustCompile(`(?m)^[ \t]*(?:(?:pub(?:\([^)\n]*\))?|export|default|async|unsafe|const|static)[ \t]+)*(?:func|fn|function)\b`)
	notName      = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "func": true, "fn": true, "function": true, "return": true, "sizeof": true, "catch": true,
		"const": true, "var": true, "import": true, "type": true, "defined": true, "alignas": true, "decltype": true, "__attribute__": true, "__declspec": true}
)

// braceBlocks finds function and loop bodies in brace languages, and in C also
// the bodies of multi-line macros, which often hold cipher rounds.
func (s *source) braceBlocks(syn lang.Syntax) {
	type open struct {
		b            block
		isFunc, loop bool
	}
	var stack []open
	boundary, parens := 0, 0
	code := s.code
	if syn.Preprocessor {
		// preprocessor lines are not part of any header
		code = directiveRE.ReplaceAllStringFunc(code, blankKeepingLines)
	}
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(':
			parens++
		case ')':
			parens = max(parens-1, 0)
		case ';':
			if parens == 0 {
				boundary = i + 1
			}
		case '{':
			header := code[boundary:i]
			lineStart := s.lines[sort.SearchInts(s.lines, i+1)-1]
			o := open{b: block{start: i}}
			o.loop = loopLineRE.MatchString(code[lineStart:i]) || loopLineRE.MatchString(header)
			// "= {" opens an initialiser, not a body
			if !o.loop && !controlRE.MatchString(header) && !strings.HasSuffix(strings.TrimRight(header, " \t\r\n"), "=") {
				// a header can follow declarations that end in no semicolon
				from := 0
				if k := keywordRE.FindAllStringIndex(header, -1); k != nil {
					from = k[len(k)-1][0]
				} else if len(header) > maxHeaderLookback {
					from = len(header) - maxHeaderLookback
				}
				clean := annotationRE.ReplaceAllStringFunc(header[from:], blankKeepingLines)
				for _, m := range headerNameRE.FindAllStringSubmatchIndex(clean, -1) {
					if name := clean[m[2]:m[3]]; !notName[name] {
						o.isFunc, o.b.name, o.b.nameOff = true, name, boundary+from+m[2]
						break
					}
				}
				if !o.isFunc {
					if m := assignedRE.FindStringSubmatchIndex(clean); m != nil {
						o.isFunc, o.b.name, o.b.nameOff = true, clean[m[2]:m[3]], boundary+from+m[2]
					}
				}
			}
			stack = append(stack, o)
			boundary, parens = i+1, 0
		case '}':
			if len(stack) > 0 {
				o := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				o.b.end = i + 1
				if o.isFunc {
					s.funcs = append(s.funcs, o.b)
				}
				if o.loop {
					s.loops = append(s.loops, o.b)
				}
			}
			boundary, parens = i+1, 0
		}
	}
	if syn.Preprocessor {
		s.macros()
	}
}

var directiveRE = regexp.MustCompile(`(?m)^[ \t]*#(?:[^\n]*\\\r?\n)*[^\n]*`)

func blankKeepingLines(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	return string(b)
}

var defineRE = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)`)

func (s *source) macros() {
	for _, m := range defineRE.FindAllStringSubmatchIndex(s.code, -1) {
		end := m[1]
		for end < len(s.code) {
			nl := strings.IndexByte(s.code[end:], '\n')
			if nl < 0 {
				end = len(s.code)
				break
			}
			line := strings.TrimRight(s.code[end:end+nl], " \t\r")
			end += nl + 1
			if !strings.HasSuffix(line, `\`) {
				break
			}
		}
		s.funcs = append(s.funcs, block{name: s.code[m[2]:m[3]], nameOff: m[2], start: m[1], end: end})
	}
}

var defRE = regexp.MustCompile(`^([ \t]*)(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)`)

// indentBlocks finds Python function bodies.
func (s *source) indentBlocks() {
	line := func(i int) string {
		end := len(s.code)
		if i+1 < len(s.lines) {
			end = s.lines[i+1]
		}
		return strings.TrimRight(s.code[s.lines[i]:end], "\r\n")
	}
	indent := func(l string) int { return len(l) - len(strings.TrimLeft(l, " \t")) }
	type open struct {
		b     block
		depth int
	}
	var stack []open
	closeTo := func(depth, at int) {
		for len(stack) > 0 && stack[len(stack)-1].depth >= depth {
			b := stack[len(stack)-1].b
			b.end = at
			s.funcs = append(s.funcs, b)
			stack = stack[:len(stack)-1]
		}
	}
	for i := range s.lines {
		l := line(i)
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, ")") {
			continue
		}
		d := indent(l)
		closeTo(d, s.lines[i])
		if m := defRE.FindStringSubmatchIndex(l); m != nil {
			stack = append(stack, open{b: block{name: l[m[4]:m[5]], nameOff: s.lines[i] + m[4], start: s.lines[i]}, depth: d})
		}
	}
	closeTo(0, len(s.code))
}
