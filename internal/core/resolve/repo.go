package resolve

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
)

// DeclaredWrapper is a wrapper the user declared in .encryp.yml: a call whose
// arguments are passed to a known sink. Sink argument k is taken from call
// argument Args[k] (a negative entry leaves that sink argument out).
type DeclaredWrapper struct {
	Lang string
	// Call is the callee as written or qualified; a call matches when its
	// symbol equals Call or one ends with a dot and the other.
	Call string
	Sink string
	Args []int
	// Source says where the declaration came from, for the finding's detail.
	Source string
}

// RepoOptions configures NewRepo.
type RepoOptions struct {
	// Sinks says which calls are known sinks. Required for wrapper and config
	// handling; without it only constants are resolved.
	Sinks Sinks
	// Config loads the config source lazily, once, the first time a config
	// read is found. May be nil: config reads then stay unknown.
	Config func() ConfigSource
	// Declared are the wrappers the user declared.
	Declared []DeclaredWrapper
	// GoModules maps each go.mod directory (repo-relative slash path, "" for
	// root) to its module path. When non-empty, Go package matching requires a
	// matching module prefix instead of falling back to directory suffixes.
	GoModules map[string]string
	// Limits bounds flow and wrapper resolution; zero fields use DefaultLimits().
	Limits Limits
}

type fileImports struct {
	file    string
	mod     string
	imports []observe.Observation
}

// Repo is the merged first-pass knowledge about a repository. It is read-only
// after NewRepo and safe for concurrent use by Rewrite.
type Repo struct {
	opts            RepoOptions
	defsByName      map[string][]*Def        // lang \x00 name
	defsByFile      map[string][]*Def        // file
	consts          map[string][]Const       // lang \x00 name
	pyImportsByName map[string][]fileImports // last segment of python module -> imports
	wrappers        int
	folded          int

	cfgOnce sync.Once
	cfg     ConfigSource

	nConst  atomic.Int64
	nCalls  atomic.Int64
	nConfig atomic.Int64
	nAmbig  atomic.Int64
}

// Stats summarises what the package did.
type Stats struct {
	// Wrappers is the number of wrapper definitions found.
	Wrappers int
	// FoldedWrappers is how many of them have at least one call site: their
	// own finding is replaced by the findings of the call sites.
	FoldedWrappers int
	// WrapperCalls is the number of call sites rewritten through a wrapper.
	WrapperCalls int
	// AmbiguousCalls is the number of call sites that could reach more than
	// one definition.
	AmbiguousCalls int
	// ConstantsResolved is the number of arguments resolved through a constant
	// of another file.
	ConstantsResolved int
	// ConfigLookups is the number of arguments recognised as config reads.
	ConfigLookups int
	// ConfigFiles is the number of config files the lookup searched (0 when no
	// config read was found).
	ConfigFiles int
}

// Note is a finding the package produces itself, where the engine has no
// observation to report: a call whose callee cannot be told apart.
type Note struct {
	File     string
	Line     int
	Col      int
	Function string
	Rule     string
	Detail   string
}

// Rule ids of the notes.
const (
	RuleAmbiguousCallee = "resolve-ambiguous-callee"
	RuleWrapperDepth    = "resolve-wrapper-depth"
)

func nameKey(lang, name string) string { return lang + "\x00" + name }

// NewRepo merges the first-pass summaries.
func NewRepo(sums []*FileSummary, opts RepoOptions) *Repo {
	opts.Limits = opts.Limits.withDefaults()
	r := &Repo{
		opts:            opts,
		defsByName:      map[string][]*Def{},
		defsByFile:      map[string][]*Def{},
		consts:          map[string][]Const{},
		pyImportsByName: map[string][]fileImports{},
	}
	for _, s := range sums {
		if s == nil {
			continue
		}
		dir := path.Dir(s.File)
		if dir == "." {
			dir = ""
		}
		for _, d := range s.Defs {
			d.dir = dir
			d.q = qualifiedName(s.Lang, s.File, d.Class, d.Name)
			r.defsByName[nameKey(s.Lang, d.Name)] = append(r.defsByName[nameKey(s.Lang, d.Name)], d)
			r.defsByFile[s.File] = append(r.defsByFile[s.File], d)
		}
		for _, c := range s.Consts {
			c.dir = dir
			c.q = qualifiedName(s.Lang, s.File, c.Class, c.Name)
			r.consts[nameKey(s.Lang, lastSegment(c.Name))] = append(r.consts[nameKey(s.Lang, lastSegment(c.Name))], c)
		}
		if langpkg.ResolveFacts(s.Lang).Reexports && len(s.Imports) > 0 {
			mod := pythonModule(s.File)
			if mod != "" {
				r.pyImportsByName[lastSegment(mod)] = append(r.pyImportsByName[lastSegment(mod)], fileImports{
					file:    s.File,
					mod:     mod,
					imports: s.Imports,
				})
			}
		}
	}
	r.expandWrappers()
	for _, s := range sums {
		if s == nil {
			continue
		}
		for _, cn := range s.Calls {
			for _, d := range r.match(s.Lang, s.File, cn.Symbol, cn.Class) {
				if r.selfCall(d, s.Lang, s.File, cn.Function, cn.Class, cn.Line) {
					continue // recursion
				}
				d.callSites++
			}
		}
	}
	for _, defs := range r.defsByName {
		for _, d := range defs {
			if d.IsWrapper() {
				r.wrappers++
				if d.callSites > 0 {
					r.folded++
				}
			}
		}
	}
	return r
}

func lastSegment(s string) string {
	i := strings.LastIndexByte(s, '.')
	if j := strings.LastIndex(s, "::"); j >= 0 && j+1 > i {
		return s[j+2:]
	}
	if i >= 0 {
		return s[i+1:]
	}
	return s
}

// qualifiedName builds the dotted name a call may use to reach a definition or
// a constant. It follows the layout conventions of each language: a Python
// module is its file path, a Java class lives in the directory of its package.
// Go names are matched by directory instead (see match).
func pythonModule(file string) string {
	dir := path.Dir(file)
	base := strings.TrimSuffix(path.Base(file), path.Ext(file))
	var parts []string
	if dir != "." {
		parts = append(parts, strings.Split(dir, "/")...)
	}
	if base != "__init__" {
		parts = append(parts, base)
	}
	return strings.Join(parts, ".")
}

func qualifiedName(lang, file, class, name string) string {
	dir := path.Dir(file)
	var mod string
	switch langpkg.ResolveFacts(lang).ModulePath {
	case langpkg.ModulePathFileDotted:
		mod = pythonModule(file)
	case langpkg.ModulePathDirDotted:
		if dir != "." {
			mod = strings.ReplaceAll(dir, "/", ".")
		}
	case langpkg.ModulePathTypeOnly:
		return join(class, name)
	default:
		return ""
	}
	q := mod
	if class != "" {
		q = join(q, class)
	}
	return join(q, name)
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "." + b
}

// match returns the definitions a call symbol may refer to. The call sits in
// file and (for methods) in class. A match is by whole dotted segments only:
// the call form must equal the definition's qualified name or be a trailing
// part of it. Instance receivers whose type the reader did not know never
// match. More than one result means the name is shared; the caller must not
// pick.
func (r *Repo) match(lang, file, sym, class string) []*Def {
	if sym == "" {
		return nil
	}
	var out []*Def
	rf := langpkg.ResolveFacts(lang)
	switch rf.Def {
	case langpkg.DefQualified:
		if langpkg.ImportFacts(lang).RelativeDots && strings.HasPrefix(sym, ".") {
			n := 0
			for n < len(sym) && sym[n] == '.' {
				n++
			}
			rest := sym[n:]
			if rest == "" {
				return nil
			}
			dir := path.Dir(file)
			var parts []string
			if dir != "." {
				parts = strings.Split(dir, "/")
			}
			if n-1 > len(parts) {
				return nil
			}
			target := join(strings.Join(parts[:len(parts)-(n-1)], "."), rest)
			for _, d := range r.defsByName[nameKey(lang, lastSegment(sym))] {
				if d.q == target {
					out = append(out, d)
				}
			}
			break
		}
		bare := !strings.Contains(sym, ".")
		recv := ""
		name := sym
		if i := strings.IndexByte(sym, '.'); i > 0 && !strings.Contains(sym[i+1:], ".") {
			recv, name = sym[:i], sym[i+1:]
		}
		self := slices.Contains(rf.SelfReceivers, recv)
		for _, d := range r.defsByName[nameKey(lang, lastSegment(sym))] {
			switch {
			case bare && rf.Bare == langpkg.BareFunctionInFile:
				if d.File == file && !d.Method && d.Name == sym {
					out = append(out, d)
				}
			case bare: // java: a method of this class or of an outer class, or a top-level jvm-like function
				if d.File == file && d.Name == sym &&
					((d.Method && (d.Class == class || strings.HasPrefix(class, d.Class+"."))) ||
						(!d.Method && d.Class == class && d.Name != d.Class)) {
					out = append(out, d)
				}
			case self:
				if d.File == file && d.Method && d.Name == name && d.Class == class {
					out = append(out, d)
				}
			default:
				if d.q == sym || strings.HasSuffix(d.q, "."+sym) {
					out = append(out, d)
				}
			}
		}
	case langpkg.DefPackageDir:
		if i := strings.LastIndexByte(sym, '.'); i < 0 {
			dir := path.Dir(file)
			if dir == "." {
				dir = ""
			}
			for _, d := range r.defsByName[nameKey(lang, sym)] {
				if !d.Method && d.dir == dir {
					out = append(out, d)
				}
			}
		} else {
			pkg, name := sym[:i], sym[i+1:]
			if len(r.opts.GoModules) > 0 {
				bestDir, bestMod := "", ""
				for modDir, m := range r.opts.GoModules {
					if m == "" {
						continue
					}
					if pkg == m || strings.HasPrefix(pkg, m+"/") {
						if len(m) > len(bestMod) || (len(m) == len(bestMod) && modDir < bestDir) {
							bestMod = m
							bestDir = modDir
						}
					}
				}
				if bestMod != "" {
					if bestDir == "." {
						bestDir = ""
					}
					sub := strings.TrimPrefix(strings.TrimPrefix(pkg, bestMod), "/")
					wantDir := path.Join(bestDir, sub)
					for _, d := range r.defsByName[nameKey(lang, name)] {
						if !d.Method && d.dir == wantDir {
							out = append(out, d)
						}
					}
				}
			} else {
				for _, d := range r.defsByName[nameKey(lang, name)] {
					if !d.Method && d.dir != "" && (pkg == d.dir || strings.HasSuffix(pkg, "/"+d.dir)) {
						out = append(out, d)
					}
				}
			}
		}
	case langpkg.DefRelativeModule:
		if !strings.Contains(sym, ".") {
			for _, d := range r.defsByFile[file] {
				if slices.Contains(rf.ConstGroup, d.Lang) && d.Name == sym {
					out = append(out, d)
				}
			}
			break
		}
		i := strings.LastIndexByte(sym, '.')
		mod, name := sym[:i], sym[i+1:]
		if name == "" || (!strings.HasPrefix(mod, "./") && !strings.HasPrefix(mod, "../")) {
			break
		}
		base := path.Join(path.Dir(file), mod)
		exts := rf.ModuleExts
		cands := make([]string, 0, 1+2*len(exts))
		cands = append(cands, base)
		for _, ext := range exts {
			cands = append(cands, base+ext)
		}
		for _, ext := range exts {
			cands = append(cands, base+"/index"+ext)
		}
		seenFile := map[string]bool{}
		for _, p := range cands {
			if seenFile[p] {
				continue
			}
			seenFile[p] = true
			for _, d := range r.defsByFile[p] {
				if slices.Contains(rf.ConstGroup, d.Lang) && d.Name == name {
					out = append(out, d)
				}
			}
		}
	case langpkg.DefFileOrUnique:
		if strings.ContainsAny(sym, ".:") {
			break
		}
		for _, d := range r.defsByFile[file] {
			if d.Lang == lang && d.Name == sym {
				out = append(out, d)
			}
		}
		if len(out) > 0 {
			break
		}
		var ext []*Def
		for _, d := range r.defsByName[nameKey(lang, sym)] {
			if !d.Static {
				ext = append(ext, d)
			}
		}
		if len(ext) == 1 {
			out = ext
		}
	case langpkg.DefSameFile:
		if rf.SelfPrefix != "" {
			sym = strings.TrimPrefix(sym, rf.SelfPrefix)
		}
		if strings.ContainsAny(sym, ".:") {
			break
		}
		for _, d := range r.defsByFile[file] {
			if d.Lang == lang && d.Name == sym {
				out = append(out, d)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out
}

// Stats returns the counters so far (call it after the second pass).
func (r *Repo) Stats() Stats {
	st := Stats{
		Wrappers: r.wrappers, FoldedWrappers: r.folded,
		WrapperCalls: int(r.nCalls.Load()), AmbiguousCalls: int(r.nAmbig.Load()),
		ConstantsResolved: int(r.nConst.Load()), ConfigLookups: int(r.nConfig.Load()),
	}
	if r.cfg != nil {
		st.ConfigFiles = r.cfg.Files()
	}
	return st
}

// Wrappers lists the wrapper definitions found, sorted by file and line, for
// reports.
func (r *Repo) Wrappers() []*Def {
	var out []*Def
	for _, defs := range r.defsByName {
		for _, d := range defs {
			if d.IsWrapper() {
				out = append(out, d)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out
}

// CallSites returns how many call forms reach the definition.
func (d *Def) CallSites() int { return d.callSites }

func (r *Repo) config() ConfigSource {
	if r.opts.Config == nil {
		return nil
	}
	r.cfgOnce.Do(func() { r.cfg = r.opts.Config() })
	return r.cfg
}

// label names a definition for messages.
func (d *Def) label() string {
	n := d.Name
	if d.Class != "" {
		n = d.Class + "." + n
	}
	return fmt.Sprintf("%s (%s:%d)", n, d.File, d.Line)
}

// fileCtx is the working state of rewriting one file.
type fileCtx struct {
	r       *Repo
	lang    string
	file    string
	imports []observe.Observation
	// index is built on the first constant lookup; linked holds the included
	// files of languages where they do not depend on the name looked up.
	index  *importIndex
	linked map[string]map[string]bool
	// assigns maps function \x00 class \x00 name to the assignment observations.
	assigns map[string][]observe.Observation
	// flows are the tables for following variables to their values.
	flows *flowSources
	// defs maps function \x00 class to the definition observation of the
	// function (for the multi-hop note).
	defs map[string]observe.Observation
	// localNonEnvConsts records class \x00 name for constants defined in this
	// file without an env lookup (so they shadow imported env settings).
	localNonEnvConsts map[string]bool
	// foldedAt are the positions of the sink calls of folded wrappers defined
	// in this file; their own findings are replaced by those of the call sites.
	foldedAt map[filePos]bool
	// foldedCalls are the positions of nested wrapper calls whose sinks were
	// composed into an outer wrapper defined in this file.
	foldedCalls map[filePos]bool
	// loneAt are the sink calls of wrappers nobody in the repository calls;
	// they stay as findings and say so.
	loneAt map[filePos]string
	notes  []Note
}

type filePos struct {
	file string
	line int
	col  int
}

func assignKey(fn, class, name string) string { return fn + "\x00" + class + "\x00" + name }

func (r *Repo) newFileCtx(obs []observe.Observation) *fileCtx {
	f := &fileCtx{
		r: r, lang: obs[0].Lang, file: obs[0].File,
		assigns: map[string][]observe.Observation{}, defs: map[string]observe.Observation{},
		localNonEnvConsts: map[string]bool{},
		foldedAt:          map[filePos]bool{}, foldedCalls: map[filePos]bool{}, loneAt: map[filePos]string{},
		flows: newFlowSources(obs),
	}
	for _, o := range obs {
		switch o.Kind {
		case observe.KindImport:
			f.imports = append(f.imports, o)
		case observe.KindAssignment:
			k := assignKey(o.Function, o.Class, o.Symbol)
			f.assigns[k] = append(f.assigns[k], o)
		case observe.KindDefinition:
			f.defs[o.Function+"\x00"+o.Class] = o
		case observe.KindConstant:
			if o.Env == nil {
				name := o.Symbol
				if o.Class != "" && strings.HasPrefix(name, o.Class+".") {
					name = name[len(o.Class)+1:]
				}
				f.localNonEnvConsts[o.Class+"\x00"+name] = true
			}
		}
	}
	return f
}

// Rewrite returns the observations the engine should match for one file, and
// the notes for calls it could not decide. The input is not modified. The
// output is sorted.
func (r *Repo) Rewrite(obs []observe.Observation) ([]observe.Observation, []Note) {
	if len(obs) == 0 {
		return obs, nil
	}
	f := r.newFileCtx(obs)
	for _, d := range r.defsByFile[f.file] {
		if !d.IsWrapper() {
			continue
		}
		for _, s := range d.Sinks {
			if s.Obs.File != f.file {
				continue
			}
			k := filePos{s.Obs.File, s.Obs.Line, s.Obs.Col}
			if d.callSites > 0 {
				f.foldedAt[k] = true
			} else {
				f.loneAt[k] = fmt.Sprintf("%s is a wrapper (its parameter flows into %s) and no call to it was found in the repository", d.label(), s.Obs.Symbol)
			}
		}
		if d.callSites > 0 {
			for _, c := range d.Calls {
				if d.ComposedCalls[[2]int{c.Line, c.Col}] {
					f.foldedCalls[filePos{c.File, c.Line, c.Col}] = true
				}
			}
		}
	}
	out := make([]observe.Observation, 0, len(obs))
	changed := false
	for _, o := range obs {
		if o.Kind != observe.KindCall {
			out = append(out, o)
			continue
		}
		k := filePos{o.File, o.Line, o.Col}
		if (f.foldedAt[k] && f.isSink(o)) || f.foldedCalls[k] {
			changed = true
			continue // replaced by the findings of its wrapper's call sites
		}
		rep := f.rewriteCall(o)
		if note, ok := f.loneAt[k]; ok && len(rep) == 1 && f.isSink(o) {
			rep[0].Via = joinVia(rep[0].Via, note)
		}
		if len(rep) != 1 || !sameObs(rep[0], o) {
			changed = true
		}
		out = append(out, rep...)
	}
	if !changed && len(f.notes) == 0 {
		return obs, nil
	}
	observe.Sort(out)
	return out, f.notes
}

func (f *fileCtx) isSink(o observe.Observation) bool {
	return len(f.reads(o)) > 0
}

// reads are the arguments the bindings of a call read, with the file's
// wildcard imports tried for a symbol the reader could not qualify.
func (f *fileCtx) reads(o observe.Observation) []ArgRead {
	if f.r.opts.Sinks == nil {
		return nil
	}
	return f.r.opts.Sinks.Reads(o.Lang, o.Symbol, f.flows.wild...)
}

// wildcards are the packages the file imports in full (import a.b.*).
func wildcards(obs []observe.Observation) []string {
	var out []string
	for _, o := range obs {
		if o.Kind == observe.KindImport {
			if p, ok := strings.CutSuffix(o.Symbol, ".*"); ok {
				out = append(out, p)
			}
		}
	}
	return out
}

func sameObs(a, b observe.Observation) bool {
	if a.Via != b.Via || a.Group != b.Group || a.MaxConfidence != b.MaxConfidence || len(a.Args) != len(b.Args) {
		return false
	}
	for i := range a.Args {
		if a.Args[i] != b.Args[i] {
			return false
		}
	}
	return true
}

// rewriteCall fills in the values of variable arguments and applies the
// constant, wrapper and config rewrites to one call. Several possible values
// give one reading each, grouped so that the engine reports them as candidates.
func (f *fileCtx) rewriteCall(o observe.Observation) []observe.Observation {
	variants, group := f.flow(o)
	if len(variants) == 1 {
		return f.rewriteOne(variants[0])
	}
	sink := f.isSink(o)
	var out []observe.Observation
	if !sink {
		out = append(out, o) // the call itself stays; it binds nothing
	}
	for _, v := range variants {
		rep := f.rewriteOne(v)
		if !sink {
			rep = rep[1:]
		}
		for _, x := range rep {
			x.Group = group
			out = append(out, x)
		}
	}
	return out
}

// rewriteOne applies the constant, wrapper and config rewrites to one reading
// of a call.
func (f *fileCtx) rewriteOne(o observe.Observation) []observe.Observation {
	o = f.resolveConstants(o)
	if !f.isSink(o) {
		if syn, ok := f.wrapperCall(o); ok {
			out := []observe.Observation{o} // the call itself stays; it binds nothing
			for _, s := range syn {
				out = append(out, f.configPass(s)...)
			}
			return out
		}
		return []observe.Observation{o}
	}
	return f.configPass(o)
}
