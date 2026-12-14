package resolve

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/trace"
)

// resolveConstants sets Resolved on the identifier arguments of a call that no
// reader could fold because the constant lives in another file. Only a whole
// identifier is looked up (never a part of an expression), only constants the
// readers reported with a literal value count, and the value is set only when
// every matching definition agrees.
func (f *fileCtx) resolveConstants(o observe.Observation) observe.Observation {
	var args []observe.Arg
	var notes []string
	for i, a := range o.Args {
		if a.Kind != observe.ArgIdentifier || a.Resolved != "" || a.Value == "" {
			continue
		}
		if f.shadowed(o, a.Value) {
			continue
		}
		val, prov, note, source := f.lookupConst(a.Value)
		if note != "" {
			notes = append(notes, note)
			continue
		}
		if val == "" {
			continue
		}
		if args == nil {
			args = append([]observe.Arg(nil), o.Args...)
		}
		args[i].Resolved, args[i].Provenance = val, prov
		o.Trace = trace.Append(o.Trace, source)
		o.MaxConfidence = capConf(o.MaxConfidence, "medium") // matched by name across files
		f.r.nConst.Add(1)
	}
	if args != nil {
		o.Args = args
	}
	if len(notes) > 0 {
		o.Via = joinVia(o.Via, strings.Join(notes, "; "))
	}
	return o
}

// shadowed reports whether the identifier is a parameter of the enclosing
// function or assigned inside it: then the name is local, and a constant of
// another file with the same name is not what the call reads.
func (f *fileCtx) shadowed(o observe.Observation, text string) bool {
	head := text
	if i := strings.IndexByte(text, '.'); i > 0 {
		head = text[:i]
	}
	if len(f.assigns[assignKey(o.Function, o.Class, head)]) > 0 {
		return true
	}
	if def, ok := f.defs[o.Function+"\x00"+o.Class]; ok {
		for _, p := range def.Args {
			if strings.TrimLeft(p.Value, "*") == head {
				return true
			}
		}
	}
	return false
}

func joinVia(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// importLocal is the name an import observation binds in its file: the alias
// when there is one, else the last element of the path without a Go major
// version suffix.
func importLocal(lang string, imp observe.Observation) string {
	if imp.Value != "" && imp.Value != "_" && imp.Value != "." {
		return imp.Value
	}
	sym := strings.TrimSuffix(imp.Symbol, ".*")
	elems := strings.FieldsFunc(sym, func(r rune) bool { return r == '/' || r == '.' })
	if len(elems) == 0 {
		return ""
	}
	last := elems[len(elems)-1]
	if lang == "go" && len(elems) > 1 && strings.Contains(sym, "/") && isMajor(last) {
		last = elems[len(elems)-2]
	}
	return last
}

func isMajor(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	_, err := strconv.Atoi(s[1:])
	return err == nil
}

// lookupConst finds the value of the identifier text among the constants of
// the other files of the language. It returns the value and its provenance,
// or a note when the definitions disagree.
func (f *fileCtx) lookupConst(text string) (val, prov, note string, source trace.Step) {
	r := f.r
	list := r.consts[nameKey(f.lang, lastSegment(text))]
	if len(list) == 0 {
		return "", "", "", trace.Step{}
	}
	head, rest := text, ""
	if i := strings.IndexByte(text, '.'); i > 0 {
		head, rest = text[:i], text[i:]
	}
	var quals []string
	add := func(q string) {
		for _, x := range quals {
			if x == q {
				return
			}
		}
		quals = append(quals, q)
	}
	for _, imp := range f.imports {
		sym := strings.TrimSuffix(imp.Symbol, ".*")
		if sym == "" {
			continue
		}
		switch {
		case strings.HasSuffix(imp.Symbol, ".*"):
			add(sym + "." + text)
		case rest != "" && importLocal(f.lang, imp) == head:
			add(sym + rest)
		case rest == "" && importLocal(f.lang, imp) == text:
			add(sym)
		}
		if strings.HasPrefix(text, sym+".") {
			add(text)
		}
	}
	dir := path.Dir(f.file)
	if dir == "." {
		dir = ""
	}
	var matches []Const
	for _, c := range list {
		if c.File == f.file {
			continue
		}
		ok := false
		for _, q := range quals {
			if f.lang == "go" {
				if i := strings.LastIndexByte(q, '.'); i > 0 && q[i+1:] == c.Name && c.dir != "" && (q[:i] == c.dir || strings.HasSuffix(q[:i], "/"+c.dir)) {
					ok = true
				}
			} else if c.q == q || strings.HasSuffix(c.q, "."+q) {
				ok = true
			}
		}
		// without an import the name is looked up in the same package (same
		// directory): Go package-level names, Java Class.NAME
		if !ok && c.dir == dir {
			switch f.lang {
			case "go":
				ok = rest == "" && c.Class == "" && c.Name == text
			case "java":
				ok = rest != "" && join(c.Class, c.Name) == text
			}
		}
		if ok {
			matches = append(matches, c)
		}
	}
	if len(matches) == 0 {
		return "", "", "", trace.Step{}
	}
	vals := map[string]bool{}
	for _, c := range matches {
		vals[c.Value] = true
	}
	if len(vals) > 1 {
		var parts []string
		for _, c := range matches {
			parts = append(parts, fmt.Sprintf("%s:%d = %q", c.File, c.Line, c.Value))
		}
		sort.Strings(parts)
		return "", "", fmt.Sprintf("%s matches constants that disagree (%s); not guessed", text, strings.Join(parts, ", ")), trace.Step{}
	}
	c := matches[0]
	for _, m := range matches {
		if m.File < c.File {
			c = m
		}
	}
	return c.Value, fmt.Sprintf("const %s at %s:%d", join(c.Class, c.Name), c.File, c.Line), "", trace.Step{File: c.File, Line: c.Line, Kind: "constant", Symbol: c.Name}
}
