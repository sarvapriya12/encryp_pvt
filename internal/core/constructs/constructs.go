// Package constructs looks for hand-written cryptography: code that carries the
// constants or the shape of an algorithm instead of calling a library.
//
// The package knows no algorithm. Every fingerprint is data
// (knowledge.Construction). A match nominates; it never says the code computes
// the algorithm correctly, and function names are never used to decide.
package constructs

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"encrypinv/internal/core/knowledge"
)

// Hit is one fingerprint found in a file.
type Hit struct {
	Rule     knowledge.Construction
	Line     int
	Col      int
	Function string
	Evidence string // mentioned, called or implemented

	structural bool
}

type rule struct {
	c                   knowledge.Construction
	values, unless      []uint64
	sequence, xorPair   []uint64
	line, name, notName *regexp.Regexp
	constructor, call   *regexp.Regexp
}

// Detector holds the compiled fingerprints.
type Detector struct{ rules []rule }

// New compiles the fingerprints.
func New(cs []knowledge.Construction) (*Detector, error) {
	d := &Detector{}
	for _, c := range cs {
		r := rule{c: c}
		nums := func(in []string) (out []uint64) {
			for _, v := range in {
				n, err := strconv.ParseUint(v, 0, 64)
				if err != nil {
					return nil
				}
				out = append(out, n)
			}
			return out
		}
		r.values, r.unless = nums(c.Values), nums(c.Unless)
		r.sequence, r.xorPair = nums(c.Sequence), nums(c.XorPair)
		var err error
		compile := func(re string) *regexp.Regexp {
			if re == "" || err != nil {
				return nil
			}
			var x *regexp.Regexp
			x, err = regexp.Compile(re)
			return x
		}
		if l := c.Line; l != nil {
			r.line, r.name, r.notName = compile(l.Regex), compile(l.NameRegex), compile(l.NotName)
		}
		if l := c.Loop; l != nil {
			r.constructor, r.call = compile(l.Constructor), compile(l.Call)
		}
		if err != nil {
			return nil, fmt.Errorf("construction %s: %w", c.ID, err)
		}
		d.rules = append(d.rules, r)
	}
	return d, nil
}

// Languages the detector reads.
func Reads(lang string) bool { return slices.Contains(knowledge.CodeLanguages, lang) }

// Find reports the fingerprints in one file, in line order. A rule is reported
// once per function; a rule about constants once per file. Constants of an
// algorithm whose code shape was also found are not reported again.
func (d *Detector) Find(content []byte, lang string) []Hit {
	if d == nil || len(d.rules) == 0 || !Reads(lang) {
		return nil
	}
	s := read(content, lang)
	mixes := strings.Contains(s.code, "^") && (strings.Contains(s.code, "<<") || strings.Contains(s.code, ">>") || strings.Contains(s.code, "rot"))
	var hits []Hit
	seen := map[string]bool{}
	for _, r := range d.rules {
		if len(r.c.Languages) > 0 && !slices.Contains(r.c.Languages, lang) {
			continue
		}
		add := func(off int, evidence string, structural bool) {
			line, col := s.position(off)
			h := Hit{Rule: r.c, Line: line, Col: col, Evidence: evidence, structural: structural}
			if f, ok := s.function(off); ok {
				h.Function = f.name
				// an implementation is a property of its function: report it there
				if structural && r.c.Loop == nil {
					h.Line, h.Col = s.position(f.nameOff)
				}
			}
			key := r.c.ID
			if structural {
				key += "\x00" + h.Function
			}
			if !seen[key] {
				seen[key] = true
				hits = append(hits, h)
			}
		}
		constant := func(off int) {
			ev := "mentioned"
			if mixes {
				ev = "implemented"
			}
			add(off, ev, false)
		}
		switch {
		case r.values != nil:
			other := slices.ContainsFunc(s.numbers, func(x number) bool { return slices.Contains(r.unless, x.value) })
			if off, ok := distinct(s, r.values, r.c.Min, r.c.Scalar); ok && !other {
				constant(off)
			}
		case r.sequence != nil:
			if off, ok := run(s, r.sequence); ok {
				constant(off)
			}
		case r.c.Strings != nil:
			for _, l := range s.strs {
				if slices.Contains(r.c.Strings, l.value) {
					constant(l.off)
					break
				}
			}
		case r.c.Rotations != nil:
			for _, f := range s.funcs {
				if rotates(s.code[f.nameOff:f.end], r.c.Rotations) {
					add(f.nameOff, "implemented", true)
				}
			}
		case r.xorPair != nil:
			for _, f := range s.funcs {
				if xorsAll(s, f, r.xorPair) {
					add(f.nameOff, "implemented", true)
				}
			}
		case r.line != nil:
			for i, start := range s.lines {
				end := len(s.code)
				if i+1 < len(s.lines) {
					end = s.lines[i+1]
				}
				if off, ok := r.matchLine(s, s.code[start:end]); ok {
					add(start+off, "implemented", true)
				}
			}
		case r.call != nil:
			for _, off := range r.loopCalls(s) {
				add(off, "called", true)
			}
		}
	}
	shaped := map[string]bool{}
	for _, h := range hits {
		if h.structural && h.Rule.Entity != "" {
			shaped[h.Rule.Entity] = true
		}
	}
	hits = slices.DeleteFunc(hits, func(h Hit) bool {
		if h.structural {
			return false
		}
		return shaped[h.Rule.Entity] || slices.ContainsFunc(h.Rule.Candidates, func(c string) bool { return shaped[c] })
	})
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Line != hits[j].Line {
			return hits[i].Line < hits[j].Line
		}
		return hits[i].Rule.ID < hits[j].Rule.ID
	})
	return hits
}

// listed reports whether a number is an entry of a list or an indexed table.
func listed(s *source, x number) bool {
	before := strings.TrimRight(s.code[:x.off], " \t\r\n-")
	after := strings.TrimLeft(s.code[x.end:], " \t\r\n")
	return before != "" && strings.IndexByte(",{[:", before[len(before)-1]) >= 0 &&
		after != "" && strings.IndexByte(",}]:", after[0]) >= 0
}

// distinct finds at least n different values of the set.
func distinct(s *source, set []uint64, n int, scalar bool) (int, bool) {
	found := map[uint64]bool{}
	first := -1
	for _, x := range s.numbers {
		if slices.Contains(set, x.value) && !(scalar && listed(s, x)) {
			if first < 0 {
				first = x.off
			}
			found[x.value] = true
		}
	}
	return first, len(found) >= n
}

// between two table entries: separators, brackets, signs and casts
var betweenRE = regexp.MustCompile(`^(?:[\s,{}\[\]\-]|\(\s*\w+(?:\s+\w+)?\s*\))*$`)

// run finds the values as consecutive entries.
func run(s *source, seq []uint64) (int, bool) {
	for i := 0; i+len(seq) <= len(s.numbers); i++ {
		k := 0
		for ; k < len(seq); k++ {
			x := s.numbers[i+k]
			if x.value != seq[k] || (k > 0 && !betweenRE.MatchString(s.code[s.numbers[i+k-1].end:x.off])) {
				break
			}
		}
		if k == len(seq) {
			return s.numbers[i].off, true
		}
	}
	return 0, false
}

var (
	rotateCallRE   = regexp.MustCompile(`\b\w*(?:rot|Rot|ROT)\w*\s*\([^;{}]*?,\s*(\d+)\s*\)`)
	rotateMethodRE = regexp.MustCompile(`\.rotate_left\(\s*(\d+)\s*\)`)
	shiftLeftRE    = regexp.MustCompile(`<<\s*(\d+)`)
	shiftRightRE   = regexp.MustCompile(`>>>?\s*(?:(\d+)|\(\s*32\s*-\s*(\d+)\s*\))`)
	xorRE          = regexp.MustCompile(`\^|\bXOR\w*\b`)
	addRE          = regexp.MustCompile(`\+|\bPLUS\w*\b|wrapping_add`)
)

// rotates reports whether code rotates 32-bit words by every distance, next to
// an XOR and an addition. A lone shift is not a rotation: the left shift needs
// its matching right shift.
func rotates(code string, want []int) bool {
	if !xorRE.MatchString(code) || !addRE.MatchString(code) {
		return false
	}
	have := map[int]bool{}
	atoi := func(v string) int { n, _ := strconv.Atoi(v); return n }
	for _, re := range []*regexp.Regexp{rotateCallRE, rotateMethodRE} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			have[atoi(m[1])] = true
		}
	}
	right := map[int]bool{} // the left distance a right shift completes
	for _, m := range shiftRightRE.FindAllStringSubmatch(code, -1) {
		if m[1] != "" {
			right[32-atoi(m[1])] = true
		} else {
			right[atoi(m[2])] = true
		}
	}
	for _, m := range shiftLeftRE.FindAllStringSubmatch(code, -1) {
		if n := atoi(m[1]); right[n] {
			have[n] = true
		}
	}
	for _, w := range want {
		if !have[w] {
			return false
		}
	}
	return true
}

// xorsAll reports whether every constant is an operand of an XOR in the block.
func xorsAll(s *source, f block, want []uint64) bool {
	found := map[uint64]bool{}
	for _, x := range s.numbers {
		if x.off < f.start || x.off >= f.end || !slices.Contains(want, x.value) {
			continue
		}
		before := strings.TrimRight(s.code[f.start:x.off], " \t\r\n(")
		after := strings.TrimLeft(s.code[x.end:f.end], " \t\r\n)uUlL")
		if strings.HasSuffix(before, "^") || strings.HasSuffix(before, "^=") || strings.HasPrefix(after, "^") {
			found[x.value] = true
		}
	}
	for _, w := range want {
		if !found[w] {
			return false
		}
	}
	return true
}

func (r *rule) matchLine(s *source, line string) (int, bool) {
	m := r.line.FindStringSubmatchIndex(line)
	if m == nil {
		return 0, false
	}
	group := func(name string) string {
		i := r.line.SubexpIndex(name)
		if i < 0 || m[2*i] < 0 {
			return ""
		}
		return line[m[2*i]:m[2*i+1]]
	}
	l := r.c.Line
	for _, g := range l.Same {
		if group(g) != group(l.Same[0]) {
			return 0, false
		}
	}
	if l.Name != "" {
		name := group(l.Name)
		if (r.name != nil && !r.name.MatchString(name)) || (r.notName != nil && r.notName.MatchString(name)) {
			return 0, false
		}
	}
	return m[0], true
}

// loopCalls finds the calls that sit in a loop which XORs nothing.
func (r *rule) loopCalls(s *source) []int {
	vars := map[string]bool{}
	if r.constructor != nil {
		i := r.constructor.SubexpIndex("var")
		for _, m := range r.constructor.FindAllStringSubmatch(s.code, -1) {
			vars[m[i]] = true
		}
		if len(vars) == 0 {
			return nil
		}
	}
	var out []int
	for _, loop := range s.loops {
		body := s.code[loop.start:loop.end]
		if strings.Contains(body, "^") || strings.Contains(strings.ToLower(body), "xor") {
			continue
		}
		for _, m := range r.call.FindAllStringSubmatchIndex(body, -1) {
			if r.constructor != nil {
				i := r.call.SubexpIndex("var")
				if !vars[body[m[2*i]:m[2*i+1]]] {
					continue
				}
			}
			out = append(out, loop.start+m[0])
		}
	}
	return out
}
