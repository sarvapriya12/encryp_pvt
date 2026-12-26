package scan

import (
	"sort"
	"strings"

	"encrypinv/internal/core/knowledge"
	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/resolve"
)

// Index holds the lookup tables built once from a knowledge base and shared,
// read-only, by every file match.
type Index struct {
	kb *knowledge.KB
	// bindings maps language + "\x00" + library + "." + symbol to the bindings.
	bindings     map[string][]knowledge.Binding
	memberNames  map[string][]knowledge.Binding // language + terminal call name
	constructors map[string]string
	// modeLike holds the entities that name a mode of operation (type mode, or
	// aead) because some composition combines them with a block cipher: GCM is
	// mode-like (AES-GCM = AES + GCM), ChaCha20-Poly1305 is not.
	modeLike map[string]bool
	count    int
	// libSymbols holds, per language, the sorted symbols of the bindings that
	// are not about random numbers: the import of a module that has such
	// symbols is a crypto library import (see the library fallback).
	libSymbols map[string][]string
	// libNames holds, per language, the library names of those bindings.
	libNames map[string]map[string]bool
	// namespaces holds, per language, crypto package prefixes (longest-first).
	namespaces map[string][]string
	// inert lists symbols under a crypto namespace that are never crypto uses.
	inert map[string]bool
	// constructorNS holds, per language, the namespaces whose members are
	// constructors that name an algorithm when passed as a value.
	constructorNS map[string][]string
	// paramSpecs are the constructors that only carry parameters of another call.
	paramSpecs []knowledge.ParamSpec
}

// paramSpec returns the parameter specification a call to sym is, or nil.
func (ix *Index) paramSpec(sym string) *knowledge.ParamSpec {
	for i := range ix.paramSpecs {
		if strings.HasSuffix(sym, ix.paramSpecs[i].SymbolSuffix) {
			return &ix.paramSpecs[i]
		}
	}
	return nil
}

// NewIndex builds the indexes of kb.
func NewIndex(kb *knowledge.KB) *Index { return NewIndexWith(kb, nil) }

// NewIndexWith builds the indexes of kb plus extra bindings (the ones the user
// declared in .encryp.yml). The extra bindings are not part of kb.
func NewIndexWith(kb *knowledge.KB, extra []knowledge.Binding) *Index {
	ix := &Index{kb: kb, bindings: map[string][]knowledge.Binding{}, memberNames: map[string][]knowledge.Binding{}, constructors: map[string]string{}, modeLike: map[string]bool{}, libSymbols: map[string][]string{}, libNames: map[string]map[string]bool{}, namespaces: map[string][]string{}, inert: map[string]bool{}}
	all := append(kb.Bindings(), extra...)
	for _, b := range all {
		if b.Match == "member-name" {
			ix.memberNames[bindingKey(b.Language, b.Symbol)] = append(ix.memberNames[bindingKey(b.Language, b.Symbol)], b)
			ix.count++
			continue
		}
		k := bindingKey(b.Language, indexSymbol(b.Language, b.Symbol))
		ix.bindings[k] = append(ix.bindings[k], b)
		if b.ConstructorType != "" {
			ix.constructors[k] = b.ConstructorType
		}
		ix.count++
		if b.Role != "rng" {
			ix.libSymbols[b.Language] = append(ix.libSymbols[b.Language], b.Symbol)
			if ix.libNames[b.Language] == nil {
				ix.libNames[b.Language] = map[string]bool{}
			}
			ix.libNames[b.Language][b.Library] = true
		}
	}
	for _, l := range ix.libSymbols {
		sort.Strings(l)
	}
	for _, id := range kb.IDs() {
		parts := kb.Parts(id)
		cipher := false
		for _, p := range parts {
			if e, ok := kb.Entity(p.Entity); ok && e.Type == "block-cipher" {
				cipher = true
			}
		}
		if !cipher {
			continue
		}
		for _, p := range parts {
			if e, ok := kb.Entity(p.Entity); ok && (e.Type == "mode" || e.Type == "aead") {
				ix.modeLike[e.ID] = true
			}
		}
	}
	for _, ns := range kb.Namespaces() {
		ix.namespaces[ns.Language] = append(ix.namespaces[ns.Language], ns.Prefix)
		if ns.ConstructorMembers {
			if ix.constructorNS == nil {
				ix.constructorNS = map[string][]string{}
			}
			ix.constructorNS[ns.Language] = append(ix.constructorNS[ns.Language], ns.Prefix)
		}
		for _, sym := range ns.Inert {
			ix.inert[bindingKey(ns.Language, sym)] = true
		}
	}
	ix.paramSpecs = kb.ParamSpecs()
	for lang, ps := range ix.namespaces {
		sort.Slice(ps, func(i, j int) bool {
			if len(ps[i]) != len(ps[j]) {
				return len(ps[i]) > len(ps[j])
			}
			return ps[i] < ps[j]
		})
		ix.namespaces[lang] = ps
	}
	return ix
}

// KB returns the knowledge base behind the index.
func (ix *Index) KB() *knowledge.KB { return ix.kb }

// Bindings returns the number of bindings indexed.
func (ix *Index) Bindings() int { return ix.count }

func bindingKey(lang, full string) string { return lang + "\x00" + full }

func indexSymbol(lang, symbol string) string {
	if langpkg.Get(lang).Calls.CaseInsensitive {
		return strings.ToLower(symbol)
	}
	return symbol
}

// candidates returns the bindings an observed symbol may refer to. A symbol
// the reader qualified (or the code wrote in full) matches exactly. A symbol
// the reader could not qualify (a wildcard-imported or implicit name) is tried
// under every wildcard import of the file and the language's implicit imports.
// The result is sorted by binding ID.
func (ix *Index) candidates(lang, symbol string, wildcards []string) []knowledge.Binding {
	facts := langpkg.ImportFacts(lang)
	if facts.ModulePrefix != "" {
		symbol = strings.TrimPrefix(symbol, facts.ModulePrefix) // "node:crypto" is the module "crypto"
	}
	if symbol == "" {
		return nil
	}
	normSym := indexSymbol(lang, symbol)
	if bs := ix.bindings[bindingKey(lang, normSym)]; len(bs) > 0 {
		return bs
	}
	// A call with type arguments (Hkdf::<Sha256>::new) falls back to the
	// binding written without them; the written symbol always wins.
	if bare := knowledge.StripTypeArgs(normSym); bare != normSym {
		if bs := ix.bindings[bindingKey(lang, bare)]; len(bs) > 0 {
			return bs
		}
	}
	seen := map[string]bool{}
	var out []knowledge.Binding
	try := func(prefix string) {
		for _, b := range ix.bindings[bindingKey(lang, prefix+"."+symbol)] {
			if !seen[b.ID] {
				seen[b.ID] = true
				out = append(out, b)
			}
		}
	}
	for _, p := range wildcards {
		try(p)
	}
	for _, p := range facts.Implicit {
		try(p)
	}
	if len(out) == 0 {
		name := symbol
		if i := strings.LastIndexByte(name, '.'); i >= 0 {
			name = name[i+1:]
		}
		out = append(out, ix.memberNames[bindingKey(lang, name)]...)
		out = append(out, ix.memberNames[bindingKey("*", name)]...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// exact reports whether some binding has exactly this symbol.
func (ix *Index) exact(lang, symbol string) bool {
	return len(ix.bindings[bindingKey(lang, indexSymbol(lang, symbol))]) > 0
}

// covered reports whether one of the imports makes the symbol legitimate: the
// symbol is the import or lies below it (import a.b, symbol a.b.c).
func covered(symbol string, imports []observe.Observation) bool {
	for _, imp := range imports {
		s := strings.TrimSuffix(imp.Symbol, ".*")
		if s == "" {
			continue
		}
		if symbol == s || strings.HasPrefix(symbol, s+".") {
			return true
		}
	}
	return false
}

// wildcardPrefix returns "p" for an import symbol "p.*", else "".
func wildcardPrefix(sym string) string {
	if strings.HasSuffix(sym, ".*") {
		return strings.TrimSuffix(sym, ".*")
	}
	return ""
}

// Reads implements resolve.Sinks: the arguments the bindings of a symbol read.
func (ix *Index) Reads(lang, symbol string, wildcards ...string) []resolve.ArgRead {
	bs := ix.candidates(lang, symbol, wildcards)
	var out []resolve.ArgRead
	seen := map[resolve.ArgRead]bool{}
	add := func(r resolve.ArgRead) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	for _, b := range bs {
		if b.EntityFrom != nil {
			add(resolve.ArgRead{Arg: b.EntityFrom.Arg, Name: b.EntityFrom.Name})
		}
		for _, p := range b.Params {
			add(resolve.ArgRead{Arg: p.Arg, Name: p.Name})
		}
	}
	return out
}

// libraryImport reports whether importing sym brings in a module with bound,
// non-rng crypto APIs: some binding symbol equals sym or lies below it.
func (ix *Index) libraryImport(lang, sym string) (why string, ok bool) {
	sym = strings.TrimSuffix(sym, ".*")
	if sym == "" {
		return "", false
	}
	best := ""
	for lib := range ix.libNames[lang] {
		if (sym == lib || strings.HasPrefix(sym, lib+".") || strings.HasPrefix(sym, lib+"/")) && (best == "" || lib < best) {
			best = lib
		}
	}
	if best != "" {
		return "the library " + best, true
	}
	l := ix.libSymbols[lang]
	i := sort.SearchStrings(l, sym)
	for ; i < len(l); i++ {
		if l[i] == sym || strings.HasPrefix(l[i], sym+".") || strings.HasPrefix(l[i], sym+"/") {
			return "its API " + l[i], true
		}
		if !strings.HasPrefix(l[i], sym) {
			break
		}
	}
	return "", false
}

// ok when sym == p or starts with p+"." or p+"/" (whole segments only),
// sym is not listed inert, len(ix.candidates(lang, sym, nil)) == 0,
// and for importGated languages covered(sym, imports).
func (ix *Index) unmodeled(lang, sym string, imports []observe.Observation) (prefix string, ok bool) {
	if prefix := langpkg.ImportFacts(lang).ModulePrefix; prefix != "" {
		sym = strings.TrimPrefix(sym, prefix)
	}
	if sym == "" {
		return "", false
	}
	for _, p := range ix.namespaces[lang] {
		if sym == p || strings.HasPrefix(sym, p+".") || strings.HasPrefix(sym, p+"/") {
			prefix = p
			break
		}
	}
	if prefix == "" {
		return "", false
	}
	if ix.inert[bindingKey(lang, sym)] {
		return "", false
	}
	if len(ix.candidates(lang, sym, nil)) != 0 {
		return "", false
	}
	// A method on the result of a modeled call (sha256().hexdigest) is part of
	// that use, not an unknown operation.
	if head, _, chained := strings.Cut(sym, "()"); chained && len(ix.candidates(lang, head, nil)) != 0 {
		return "", false
	}
	if langpkg.ImportFacts(lang).Gated && !covered(sym, imports) {
		return "", false
	}
	return prefix, true
}
