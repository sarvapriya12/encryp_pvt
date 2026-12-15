package scan

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
)

// argVal is what the engine can read from one argument of a call.
type argVal struct {
	kind observe.ArgKind
	// text is the argument as written, for messages.
	text string
	// names are the whole names the argument may stand for, best first. A
	// string literal gives its value; a folded constant or expression gives the
	// folded value; an identifier gives its import-qualified forms.
	names []string
	// num is the numeric value when the argument is, or folds to, an integer.
	num    int64
	hasNum bool
	// prov says where a folded value came from (the reader's provenance).
	prov string
	// nested lists the call observations that are this argument (an argument
	// that is itself a call, such as hashes.SHA256()).
	nested []int
}

var dottedIdent = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)+$`)

// argsOf returns the arguments of an observation. A config-key observation is
// treated as a call with one argument, its value.
func argsOf(o observe.Observation) []observe.Arg {
	switch o.Kind {
	case observe.KindCall:
		return o.Args
	case observe.KindConfigKey:
		a := observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: o.Value}
		if dottedIdent.MatchString(o.Value) {
			a = observe.Arg{Kind: observe.ArgIdentifier, Value: o.Value}
		}
		return []observe.Arg{a}
	}
	return nil
}

// parseInt reads an integer lexeme (decimal, 0x, 0o, 0b, underscores, a Java
// L suffix).
func parseInt(s string) (int64, bool) {
	s = strings.ReplaceAll(strings.TrimSpace(s), "_", "")
	s = strings.TrimRight(s, "lL")
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// value reads one argument of the observation at index i.
func (fc *fileCtx) value(i int, a observe.Arg) argVal {
	v := argVal{kind: a.Kind, text: a.Value}
	switch a.Kind {
	case observe.ArgLiteral:
		switch a.LitType {
		case observe.LitString:
			v.names = []string{a.Value}
		case observe.LitNumber:
			v.names = []string{a.Value}
			v.num, v.hasNum = parseInt(a.Value)
		}
	case observe.ArgIdentifier, observe.ArgExpression:
		switch {
		case a.Resolved != "":
			v.names = []string{a.Resolved}
			v.num, v.hasNum = parseInt(a.Resolved)
			v.prov = a.Provenance
		case a.Kind == observe.ArgIdentifier:
			v.names = fc.qualified(a.Value)
			// Python's hmac digestmod accepts a hashlib constructor object.
			// Only a verified import binding supplies the short hash name;
			// an unrelated module's sha256 attribute proves nothing.
			if fc.lang == "python" {
				for _, name := range append([]string(nil), v.names...) {
					if strings.HasPrefix(name, "hashlib.") && !strings.Contains(strings.TrimPrefix(name, "hashlib."), ".") {
						v.names = append(v.names, strings.TrimPrefix(name, "hashlib."))
					}
				}
			}
		default:
			v.nested = fc.nestedCalls(i, a.Value)
		}
	}
	return v
}

// qualified returns the forms of a dotted identifier that name a library
// constant: the identifier written out through the file's imports
// (tls.VersionTLS10 with import crypto/tls gives crypto/tls.VersionTLS10),
// then the identifier as written. A bare identifier, or one whose first part is
// not bound by an import of the file, names nothing: a variable called md5 is
// not the algorithm MD5.
func (fc *fileCtx) qualified(text string) []string {
	fc.indexImports()
	dot := strings.IndexByte(text, '.')
	if dot <= 0 {
		// A bare name can still be an explicitly imported object, such as
		// `from hashlib import sha256 as digest`.
		for _, i := range fc.byLocal[text] {
			if sym := fc.imports[i].Symbol; strings.Contains(sym, ".") {
				return []string{sym}
			}
		}
		return nil
	}
	head, rest := text[:dot], text[dot:]
	var out []string
	// A set, not a search of out: a file may open thousands of namespaces.
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	// prefixed is the first import that text is written out under.
	prefixed := -1
	for k := dot; k < len(text); k++ {
		if text[k] != '.' {
			continue
		}
		if i, ok := fc.bySymbol[text[:k]]; ok && (prefixed < 0 || i < prefixed) {
			prefixed = i
		}
	}
	bound := prefixed >= 0
	// Forms are tried in the order the imports appear.
	for _, i := range fc.byLocal[head] {
		if prefixed >= 0 && prefixed < i {
			add(text)
		}
		bound = true
		add(fc.imports[i].Symbol + rest)
	}
	if prefixed >= 0 {
		add(text)
	}
	for _, p := range fc.wild {
		add(p + "." + text)
	}
	// A C# using directive opens a namespace.
	if fc.lang == "csharp" {
		for _, imp := range fc.imports {
			add(imp.Symbol + "." + text)
		}
	}
	for _, p := range implicitImports[fc.lang] {
		add(p + "." + text)
	}
	if bound {
		add(text)
	}
	return out
}

func (fc *fileCtx) indexImports() {
	if fc.byLocal != nil {
		return
	}
	fc.byLocal, fc.bySymbol = map[string][]int{}, map[string]int{}
	seen := map[[2]string]bool{}
	for i, imp := range fc.imports {
		if k := [2]string{importLocalName(imp), imp.Symbol}; !seen[k] {
			seen[k] = true
			fc.byLocal[k[0]] = append(fc.byLocal[k[0]], i)
		}
		if _, ok := fc.bySymbol[imp.Symbol]; !ok {
			fc.bySymbol[imp.Symbol] = i
		}
	}
}

// importLocalName is the name an import observation binds in its file: the
// alias when there is one, else the last element of the imported path without
// a Go major-version suffix.
func importLocalName(imp observe.Observation) string {
	if imp.Value != "" && imp.Value != "_" && imp.Value != "." {
		return imp.Value
	}
	sym := strings.TrimSuffix(imp.Symbol, ".*")
	elems := strings.FieldsFunc(sym, func(r rune) bool { return r == '/' || r == '.' })
	if len(elems) == 0 {
		return ""
	}
	last := elems[len(elems)-1]
	if len(elems) > 1 && isMajorVersion(last) && strings.Contains(sym, "/") {
		last = elems[len(elems)-2]
	}
	return last
}

func isMajorVersion(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	_, err := strconv.Atoi(s[1:])
	return err == nil
}

// nestedCalls finds the call observations that an expression argument of the
// observation at index i stands for: calls in the same function, after the
// outer call's start, whose source text equals the argument. When the same
// text occurs more than once on the line (two hashes.SHA256() inside one
// OAEP(...)), every one of them is returned: they are the same expression.
func (fc *fileCtx) nestedCalls(i int, text string) []int {
	o := fc.obs[i]
	var out []int
	line := 0
	for _, j := range fc.callsByRaw[text] {
		if j == i {
			continue
		}
		p := fc.obs[j]
		if p.Function != o.Function || p.Line < o.Line || (p.Line == o.Line && p.Col < o.Col) {
			continue
		}
		if line == 0 {
			line = p.Line
		}
		if p.Line != line {
			break
		}
		out = append(out, j)
	}
	// a call the weakness package synthesised (the sink behind a wrapper call)
	// stands for the call text; the wrapper call itself binds nothing
	sort.SliceStable(out, func(a, b int) bool { return fc.obs[out[a]].Via != "" && fc.obs[out[b]].Via == "" })
	return out
}

// lookupName resolves one whole name in the ecosystem a parse format belongs
// to. The ecosystems are vocabulary of the knowledge schema; scoped names (the
// JOSE value none) resolve only there.
func (fc *fileCtx) lookupName(parse, name string) (knowledge.Entity, bool) {
	kb := fc.e.ix.kb
	switch parse {
	case "oid":
		return kb.ResolveOID(strings.TrimSpace(name))
	case "jose-alg":
		return kb.ResolveIn("jose", name)
	case "cipher-suite", "protocol":
		return kb.ResolveIn("tls", name)
	case "ssh-name":
		return kb.ResolveIn("ssh", name)
	case "transformation":
		return kb.ResolveIn("jca", name)
	}
	return kb.Resolve(name)
}

// entRes is an entity read from an argument, with what the argument added.
type entRes struct {
	ent     knowledge.Entity
	mode    *knowledge.Entity
	padding string
	hash    *knowledge.Entity
	notes   []string
	// derived says the answer rests on a default or an unrecognised part.
	derived bool
	// bare says the transformation named an algorithm with no mode or padding.
	bare bool
	// keyBits is the key size the name itself states (aes-256-gcm).
	keyBits int
}

// entityFrom reads an entity from an argument according to a parse format. It
// returns a reason when the argument cannot be resolved.
func (fc *fileCtx) entityFrom(i int, parse string, v argVal) (*entRes, string) {
	if parse == "" {
		parse = "name"
	}
	if len(v.nested) > 0 {
		out := fc.eval(v.nested[0])
		if out.status == "resolved" && len(out.comps) > 0 {
			fc.consumeAll(v.nested)
			return &entRes{ent: primaryComp(out.comps).ent}, ""
		}
		return nil, "nested call does not resolve"
	}
	switch parse {
	case "cng-id":
		return fc.scopedIdentifier("cng", "CNG algorithm identifier", v)
	case "openssl-id":
		return fc.scopedIdentifier("openssl", "OpenSSL algorithm identifier", v)
	}
	if len(v.names) == 0 {
		switch v.kind {
		case observe.ArgLiteral:
			return nil, "is not a name"
		case observe.ArgUnknown:
			return nil, "could not be read"
		}
		return nil, "is not a literal or a resolved constant"
	}
	if parse == "transformation" {
		return fc.transformation(v)
	}
	for _, n := range v.names {
		if e, ok := fc.lookupName(parse, n); ok {
			return &entRes{ent: e, keyBits: fc.e.ix.kb.NameKeyBits(n)}, ""
		}
	}
	return nil, fmt.Sprintf("is not a known %s", parseLabel(parse))
}

// scopedIdentifier reads a bare ecosystem constant (a CNG BCRYPT_ macro or a
// PHP OPENSSL_KEYTYPE_ constant) or a string literal naming it. A bare
// identifier resolves only through that ecosystem's scoped vocabulary, so a
// variable called md5 still names nothing.
func (fc *fileCtx) scopedIdentifier(ecosystem, label string, v argVal) (*entRes, string) {
	kb := fc.e.ix.kb
	name, isString := v.text, v.kind == observe.ArgLiteral
	if len(v.names) > 0 && (isString || v.prov != "") {
		name, isString = v.names[0], true
	}
	if e, ok := kb.ResolveScoped(ecosystem, name); ok {
		return &entRes{ent: e}, ""
	}
	if isString {
		if e, ok := kb.Resolve(name); ok {
			return &entRes{ent: e}, ""
		}
	}
	return nil, "is not a known " + label
}

// roleOfType is the role an entity plays when the call that names it is used
// for every kind of primitive (BCryptOpenAlgorithmProvider).
func roleOfType(entityType, fallback string) string {
	switch entityType {
	case "hash", "xof":
		return "hash"
	case "mac":
		return "mac"
	case "kdf", "password-hash":
		return "kdf"
	case "rng":
		return "rng"
	case "signature":
		return "sign"
	case "kem", "key-agreement", "composite-kem":
		return "key-agree"
	}
	return fallback
}

func parseLabel(parse string) string {
	switch parse {
	case "oid":
		return "OID"
	case "jose-alg":
		return "JOSE algorithm"
	case "cipher-suite":
		return "cipher suite"
	case "ssh-name":
		return "SSH algorithm name"
	case "protocol":
		return "protocol"
	case "curve":
		return "curve name"
	case "transformation":
		return "transformation"
	}
	return "name"
}

// transformation reads a JCA style ALG/MODE/PADDING string. The whole string
// is tried first as a name (the knowledge base lists the transformations it
// knows as aliases); otherwise each part is resolved on its own. A bare ALG is
// flagged: the provider default applies and the string does not say which.
func (fc *fileCtx) transformation(v argVal) (*entRes, string) {
	kb := fc.e.ix.kb
	ix := fc.e.ix
	for _, n := range v.names {
		if e, ok := kb.ResolveIn("jca", n); ok {
			r := &entRes{ent: e, keyBits: kb.NameKeyBits(n)}
			if !strings.Contains(n, "/") && (e.Type == "block-cipher" || e.Type == "public-key") {
				r.notes = append(r.notes, fmt.Sprintf("%q names no mode or padding: the provider default applies", n))
				r.derived = true
				r.bare = true
			}
			if parts := strings.Split(n, "/"); len(parts) == 3 {
				fc.jcaPadding(r, parts[2])
			}
			return r, ""
		}
		parts := strings.Split(n, "/")
		if len(parts) < 2 || len(parts) > 3 {
			continue
		}
		alg, ok := kb.ResolveIn("jca", strings.TrimSpace(parts[0]))
		if !ok {
			continue
		}
		r := &entRes{ent: alg}
		if m, ok := kb.Resolve(strings.TrimSpace(parts[1])); ok && ix.isMode(m) {
			r.mode = &m
		} else {
			r.notes = append(r.notes, "mode is not recognised")
			r.derived = true
		}
		if len(parts) == 3 {
			fc.jcaPadding(r, parts[2])
		}
		return r, ""
	}
	return nil, "is not a known transformation"
}

// jcaPadding reads the third part of a transformation. NoPadding states none;
// OAEPWith<digest>And<mgf>Padding also names the digest.
func (fc *fileCtx) jcaPadding(r *entRes, part string) {
	kb := fc.e.ix.kb
	p := strings.TrimSpace(part)
	if p == "" || strings.EqualFold(p, "NoPadding") {
		return
	}
	if rest, ok := strings.CutPrefix(p, "OAEPWith"); ok {
		if digest, _, ok := strings.Cut(rest, "And"); ok {
			if h, ok := kb.ResolveIn("jca", digest); ok && h.Type == "hash" {
				r.hash = &h
			}
		}
		p = "OAEPPadding"
	}
	if pe, ok := kb.Resolve(p); ok && pe.Type == "padding" {
		r.padding = pe.ID
		return
	}
	if oaep, ok := kb.Entity("RSAES-OAEP"); ok && p == "OAEPPadding" {
		r.padding = oaep.ID
		return
	}
	r.padding = p // as written
}

func primaryComp(cs []comp) comp {
	for _, c := range cs {
		if c.primary {
			return c
		}
	}
	return cs[0]
}
