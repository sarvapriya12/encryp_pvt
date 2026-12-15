package resolve

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"encrypinv/internal/core/imports"
	langpkg "encrypinv/internal/core/lang"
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

// importLocal is the name an import observation binds in its file; the rule
// is in package imports, the language's facts in package lang.
func importLocal(lang string, imp observe.Observation) string {
	return imports.LocalName(imp, importRules(lang))
}

var wildcardSuffixes = []string{".*", "::*"}

// importRules are the import rules of resolution: paths split at "/", "." and
// ":", both wildcard spellings are dropped, and the language says whether a
// major-version element or a module declaration binds no name.
func importRules(id string) imports.Rules {
	facts := langpkg.ImportFacts(id)
	r := imports.Rules{Separators: "/.:", Stars: wildcardSuffixes, DeclValue: facts.DeclValue}
	if facts.MajorSuffix {
		r.Major = imports.MajorAtoi
	}
	return r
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
type EnvMatch = observe.EnvMatch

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

// importIndex holds the imports of one file by what a lookup asks for, so that
// the cost of a lookup does not grow with their number.
type importIndex struct {
	stars   []importRef            // wildcard imports
	byLocal map[string][]importRef // name an import binds
	bySym   map[string]int         // imported path -> first position
	mods    map[string]bool        // Rust "mod name;"
}

type importRef struct {
	pos    int
	sym    string
	symbol string // as written
}

func (f *fileCtx) imported() *importIndex {
	if f.index != nil {
		return f.index
	}
	x := &importIndex{byLocal: map[string][]importRef{}, bySym: map[string]int{}, mods: map[string]bool{}}
	seen := map[[2]string]bool{}
	facts := langpkg.ImportFacts(f.lang)
	for i, imp := range f.imports {
		if facts.DeclValue != "" && imp.Value == facts.DeclValue {
			x.mods[imp.Symbol] = true
			continue
		}
		sym := strings.TrimSuffix(strings.TrimSuffix(imp.Symbol, ".*"), "::*")
		if sym == "" {
			continue
		}
		if facts.RelativeDots && strings.HasPrefix(sym, ".") {
			sym = resolvePyImport(f.file, sym)
			if sym == "" {
				continue
			}
		}
		if _, ok := x.bySym[sym]; !ok {
			x.bySym[sym] = i
		}
		ref := importRef{pos: i, sym: sym, symbol: imp.Symbol}
		if strings.HasSuffix(imp.Symbol, ".*") || (facts.PathSep != "" && strings.HasSuffix(imp.Symbol, facts.PathSep+"*")) {
			x.stars = append(x.stars, ref)
			continue
		}
		local := importLocal(f.lang, imp)
		if k := [2]string{local, sym}; !seen[k] {
			seen[k] = true
			x.byLocal[local] = append(x.byLocal[local], ref)
		}
	}
	f.index = x
	return x
}

// importQuals writes text out under the imports of the file, in the order the
// imports appear.
func (f *fileCtx) importQuals(text, head, rest string, add func(string)) {
	x := f.imported()
	sep := langpkg.ImportFacts(f.lang).PathSep
	type qual struct {
		pos int
		q   string
	}
	var found []qual
	name := text
	if rest != "" {
		name = head
	}
	for _, ref := range x.byLocal[name] {
		found = append(found, qual{ref.pos, ref.sym + rest})
	}
	for _, ref := range x.stars {
		if strings.HasSuffix(ref.symbol, ".*") {
			found = append(found, qual{ref.pos, ref.sym + "." + text})
		} else {
			found = append(found, qual{ref.pos, ref.sym + sep + text})
		}
	}
	for k := 1; k < len(text); k++ {
		if text[k] == '.' || (sep != "" && strings.HasPrefix(text[k:], sep)) {
			if pos, ok := x.bySym[text[:k]]; ok {
				found = append(found, qual{pos, text})
			}
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].pos < found[j].pos })
	for _, q := range found {
		add(q.q)
	}
}

func (f *fileCtx) matchingConsts(text string, includeSameFile, followReexports bool, filter func(Const) bool) []Const {
	r := f.r
	head, rest := text, ""
	if i := strings.IndexByte(text, '.'); i > 0 {
		head, rest = text[:i], text[i:]
	} else if sep := langpkg.ImportFacts(f.lang).PathSep; sep != "" {
		if i := strings.Index(text, sep); i > 0 {
			head, rest = text[:i], text[i:]
		}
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
	f.importQuals(text, head, rest, add)
	if followReexports && langpkg.ResolveFacts(f.lang).Reexports {
		quals = r.expandPyReexports(quals)
	}
	dir := path.Dir(f.file)
	if dir == "." {
		dir = ""
	}
	// fileLinks maps repo-relative file path -> set of allowed constant names
	// (empty/nil set means any top-level constant in that file is linked).
	fileLinks := f.linkedConstFiles(text, head, rest, quals)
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
	langs := constLookupLangs(f.lang)
	checkName := func(seg string, aliasOnly bool) {
		for _, l := range langs {
			for _, c := range r.consts[nameKey(l, seg)] {
				if !filter(c) {
					continue
				}
				if c.File == f.file {
					if !aliasOnly && includeSameFile {
						if (rest == "" && c.Class == "" && c.Name == text) || (rest != "" && c.Class != "" && join(c.Class, c.Name) == text) {
							addMatch(c)
						}
					}
					continue
				}
				if !c.Local && f.constMatches(c, text, rest, dir, quals, fileLinks, aliasOnly) {
					addMatch(c)
				}
			}
		}
	}
	checkName(lastSegment(text), false)
	// Also check any re-exported or aliased qualified names whose last segment differs.
	for _, q := range quals {
		seg := lastSegment(q)
		if seg == lastSegment(text) {
			continue
		}
		checkName(seg, true)
	}
	return matches
}

// constLookupLangs are the languages whose constants a file of lang can see.
func constLookupLangs(id string) []string {
	if g := langpkg.ResolveFacts(id).ConstGroup; len(g) > 0 {
		return g
	}
	return []string{id}
}

func resolveRelPath(fromFile, rel string) (string, bool) {
	if rel == "" || path.IsAbs(rel) || strings.HasPrefix(rel, "/") {
		return "", false
	}
	dir := path.Dir(fromFile)
	if dir == "." {
		dir = ""
	}
	p := path.Clean(path.Join(dir, rel))
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return "", false
	}
	return p, true
}

func (f *fileCtx) linkedConstFiles(text, head, rest string, quals []string) map[string]map[string]bool {
	// Some languages (C, C++, Ruby, PHP) link whole files, whatever name is looked up.
	rf := langpkg.ResolveFacts(f.lang)
	whole := rf.WholeFile
	if whole {
		if rest != "" {
			return nil
		}
		if f.linked != nil {
			return f.linked
		}
	}
	links := map[string]map[string]bool{}
	addFile := func(file, name string) {
		if name == "" {
			if _, ok := links[file]; !ok {
				links[file] = nil
			}
			return
		}
		if links[file] == nil {
			links[file] = map[string]bool{}
		}
		links[file][name] = true
	}
	switch rf.Link {
	case langpkg.LinkRelativeModule:
		exts := rf.ModuleExts
		for _, q := range quals {
			i := strings.LastIndexByte(q, '.')
			if i <= 0 {
				continue
			}
			mod, name := q[:i], q[i+1:]
			if !strings.HasPrefix(mod, "./") && !strings.HasPrefix(mod, "../") {
				continue
			}
			base, ok := resolveRelPath(f.file, mod)
			if !ok {
				continue
			}
			addFile(base, name)
			for _, ext := range exts {
				addFile(base+ext, name)
				addFile(base+"/index"+ext, name)
			}
		}
	case langpkg.LinkQuotedInclude:
		for _, imp := range f.imports {
			if !strings.Contains(imp.Raw, "\"") {
				continue
			}
			if inc, ok := resolveRelPath(f.file, imp.Symbol); ok {
				addFile(inc, "")
			}
		}
	case langpkg.LinkRequireRelative:
		for _, imp := range f.imports {
			if !strings.HasPrefix(imp.Raw, "require_relative") && !strings.HasPrefix(imp.Symbol, "./") && !strings.HasPrefix(imp.Symbol, "../") {
				continue
			}
			if target, ok := resolveRelPath(f.file, imp.Symbol); ok {
				if !strings.HasSuffix(target, ".rb") {
					target += ".rb"
				}
				addFile(target, "")
			}
		}
	case langpkg.LinkRequire:
		for _, imp := range f.imports {
			if !strings.HasPrefix(imp.Raw, "require") && !strings.HasPrefix(imp.Raw, "include") {
				continue
			}
			if target, ok := resolveRelPath(f.file, imp.Symbol); ok {
				addFile(target, "")
			}
		}
	case langpkg.LinkModDecl:
		addRustMod := func(modPath, name string) {
			modPath = strings.TrimPrefix(modPath, "self::")
			if base, ok := resolveRelPath(f.file, strings.ReplaceAll(modPath, "::", "/")); ok {
				addFile(base+".rs", name)
				addFile(base+"/mod.rs", name)
			}
		}
		for _, q := range quals {
			if i := strings.LastIndex(q, "::"); i > 0 {
				addRustMod(q[:i], q[i+2:])
			}
		}
		if rest != "" && f.imported().mods[head] {
			addRustMod(head, lastSegment(text))
		}
	}
	if whole {
		f.linked = links
	}
	return links
}

func (f *fileCtx) constMatches(c Const, text, rest, dir string, quals []string, fileLinks map[string]map[string]bool, aliasOnly bool) bool {
	if c.Class == "" {
		if names, ok := fileLinks[c.File]; ok {
			return names == nil || names[c.Name]
		}
	}
	rf := langpkg.ResolveFacts(f.lang)
	for _, q := range quals {
		if rf.QualByDir {
			if i := strings.LastIndexByte(q, '.'); i > 0 && q[i+1:] == c.Name && c.dir != "" && (q[:i] == c.dir || strings.HasSuffix(q[:i], "/"+c.dir)) {
				return true
			}
		} else if c.q == q || strings.HasSuffix(c.q, "."+q) {
			return true
		}
	}
	if aliasOnly {
		return false
	}
	// without an import the name is looked up in the same package (same
	// directory) or by explicit type qualifier (C#).
	switch rf.Scope {
	case langpkg.ScopeSameDirBare:
		return c.dir == dir && rest == "" && c.Class == "" && c.Name == text
	case langpkg.ScopeSameDirType:
		return c.dir == dir && rest != "" && join(c.Class, c.Name) == text
	case langpkg.ScopeTypeQualified:
		return rest != "" && c.Class != "" && join(c.Class, c.Name) == text
	}
	return false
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
