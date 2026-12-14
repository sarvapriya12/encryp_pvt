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
	matches := f.matchingConsts(text, false, false, func(c Const) bool { return c.Value != "" })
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

// EnvMatch is a resolved environment-variable-backed setting.
type EnvMatch struct {
	Name    string
	Var     string
	Default string
	Helper  string
	File    string
	Line    int
}

// EnvResolver returns a lookup function for environment-backed settings
// visible from obs, using the same import and shadowing rules as lookupConst.
func (r *Repo) EnvResolver(obs []observe.Observation) func(o observe.Observation, text string) (EnvMatch, bool) {
	if r == nil || len(obs) == 0 {
		return nil
	}
	f := r.newFileCtx(obs)
	return f.lookupEnvSetting
}

func (f *fileCtx) lookupEnvSetting(o observe.Observation, text string) (EnvMatch, bool) {
	if text == "" || f.shadowed(o, text) {
		return EnvMatch{}, false
	}
	head := text
	if i := strings.IndexByte(text, '.'); i > 0 {
		head = text[:i]
	}
	if f.localNonEnvConsts[o.Class+"\x00"+head] || f.localNonEnvConsts["\x00"+head] {
		return EnvMatch{}, false
	}
	// Every definition is collected: any that is not the same environment
	// lookup (a literal, a call, a reassignment) means nothing is said.
	matches := f.matchingConsts(text, true, true, func(Const) bool { return true })
	if len(matches) == 0 || matches[0].Env == nil {
		return EnvMatch{}, false
	}
	first := *matches[0].Env
	for _, c := range matches[1:] {
		if c.Env == nil || *c.Env != first {
			return EnvMatch{}, false
		}
	}
	c := matches[0]
	for _, m := range matches[1:] {
		if m.File < c.File || (m.File == c.File && m.Line < c.Line) {
			c = m
		}
	}
	return EnvMatch{
		Name:    text,
		Var:     c.Env.Var,
		Default: c.Env.Default,
		Helper:  c.Env.Helper,
		File:    c.File,
		Line:    c.Line,
	}, true
}

func (f *fileCtx) matchingConsts(text string, includeSameFile, followReexports bool, filter func(Const) bool) []Const {
	r := f.r
	head, rest := text, ""
	if i := strings.IndexByte(text, '.'); i > 0 {
		head, rest = text[:i], text[i:]
	}
	var quals []string
	seenQual := map[string]bool{}
	add := func(q string) {
		if q == "" || seenQual[q] {
			return
		}
		seenQual[q] = true
		quals = append(quals, q)
	}
	for _, imp := range f.imports {
		sym := strings.TrimSuffix(imp.Symbol, ".*")
		if sym == "" {
			continue
		}
		if f.lang == "python" && strings.HasPrefix(sym, ".") {
			sym = resolvePyImport(f.file, sym)
			if sym == "" {
				continue
			}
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
	if followReexports && f.lang == "python" {
		quals = r.expandPyReexports(quals)
	}
	dir := path.Dir(f.file)
	if dir == "." {
		dir = ""
	}
	type constKey struct {
		file string
		line int
		name string
	}
	seenConst := map[constKey]bool{}
	var matches []Const
	addMatch := func(c Const) {
		k := constKey{c.File, c.Line, c.Name}
		if !seenConst[k] {
			seenConst[k] = true
			matches = append(matches, c)
		}
	}
	// Check constants matching text's last segment (same-file, same-package, or direct import).
	for _, c := range r.consts[nameKey(f.lang, lastSegment(text))] {
		if !filter(c) {
			continue
		}
		if c.File == f.file {
			if includeSameFile {
				if (rest == "" && c.Class == "" && c.Name == text) || (rest != "" && c.Class != "" && join(c.Class, c.Name) == text) {
					addMatch(c)
				}
			}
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
			addMatch(c)
		}
	}
	// Also check any re-exported qualified names whose last segment differs (e.g. aliased re-export).
	for _, q := range quals {
		seg := lastSegment(q)
		if seg == lastSegment(text) {
			continue
		}
		for _, c := range r.consts[nameKey(f.lang, seg)] {
			if !filter(c) || (c.File == f.file && !includeSameFile) {
				continue
			}
			if c.q == q || strings.HasSuffix(c.q, "."+q) {
				addMatch(c)
			}
		}
	}
	return matches
}

func (r *Repo) expandPyReexports(initial []string) []string {
	if len(initial) == 0 || len(r.pyImportsByName) == 0 {
		return initial
	}
	seen := map[string]bool{}
	var out []string
	type item struct {
		q     string
		depth int
	}
	var queue []item
	for _, q := range initial {
		if !seen[q] {
			seen[q] = true
			out = append(out, q)
			queue = append(queue, item{q: q, depth: 0})
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= 4 {
			continue
		}
		dot := strings.LastIndexByte(cur.q, '.')
		if dot <= 0 {
			continue
		}
		mod, name := cur.q[:dot], cur.q[dot+1:]
		for _, fi := range r.pyImportsByName[lastSegment(mod)] {
			if fi.mod != mod && !strings.HasSuffix(fi.mod, "."+mod) {
				continue
			}
			for _, imp := range fi.imports {
				sym := strings.TrimSuffix(imp.Symbol, ".*")
				if sym == "" {
					continue
				}
				if strings.HasPrefix(sym, ".") {
					sym = resolvePyImport(fi.file, sym)
					if sym == "" {
						continue
					}
				}
				var next string
				if strings.HasSuffix(imp.Symbol, ".*") {
					next = sym + "." + name
				} else if importLocal("python", imp) == name {
					next = sym
				}
				if next != "" && !seen[next] {
					seen[next] = true
					out = append(out, next)
					queue = append(queue, item{q: next, depth: cur.depth + 1})
				}
			}
		}
	}
	return out
}

func resolvePyImport(file, sym string) string {
	dots := 0
	for dots < len(sym) && sym[dots] == '.' {
		dots++
	}
	if dots == 0 {
		return sym
	}
	dir := path.Dir(file)
	var parts []string
	if dir != "." {
		parts = strings.Split(dir, "/")
	}
	up := dots - 1
	if up > len(parts) {
		return ""
	}
	parts = parts[:len(parts)-up]
	rest := sym[dots:]
	if rest != "" {
		parts = append(parts, rest)
	}
	return strings.Join(parts, ".")
}
