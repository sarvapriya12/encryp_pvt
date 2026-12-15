package signals

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
)

// fileInfo is what the patterns need to know about the file around one
// observation: its imports, and which call arguments a config-key restates.
type fileInfo struct {
	obs     []observe.Observation
	imports []observe.Observation
	wild    []string
	forms2  []fixedForm                      // expressions that are fixed by their text
	byName  map[string][]observe.Observation // assignments and constants
	defs    map[string]observe.Observation   // function \x00 class
	calls   map[string][]observe.Observation // last name -> calls
	locals  map[string][]string              // name an import binds -> paths
	// required remembers imports2 per prefix list: it is asked for every
	// observation of the file.
	required map[*string]bool
}

func newFileInfo(obs []observe.Observation) *fileInfo {
	fi := &fileInfo{obs: obs, byName: map[string][]observe.Observation{}, defs: map[string]observe.Observation{}, calls: map[string][]observe.Observation{},
		locals: map[string][]string{}, required: map[*string]bool{}}
	for _, o := range obs {
		switch o.Kind {
		case observe.KindAssignment, observe.KindConstant:
			name := o.Symbol
			if o.Class != "" {
				name = strings.TrimPrefix(name, o.Class+".")
			}
			fi.byName[name] = append(fi.byName[name], o)
		case observe.KindDefinition:
			fi.defs[o.Function+"\x00"+o.Class] = o
		case observe.KindCall:
			fi.calls[lastSegment(o.Symbol)] = append(fi.calls[lastSegment(o.Symbol)], o)
		}
		if o.Kind != observe.KindImport {
			continue
		}
		fi.imports = append(fi.imports, o)
		if local := importLocal(o); !slices.Contains(fi.locals[local], o.Symbol) {
			fi.locals[local] = append(fi.locals[local], o.Symbol)
		}
		if strings.HasSuffix(o.Symbol, ".*") {
			fi.wild = append(fi.wild, strings.TrimSuffix(o.Symbol, ".*"))
		}
	}
	return fi
}

// unixSocketReceiver reports a Python aiohttp session whose nearest binding
// came from a ClientSession with a UnixConnector. An http:// URL is only a
// routing placeholder for that transport and does not imply network HTTP.
func (fi *fileInfo) unixSocketReceiver(call observe.Observation) bool {
	if call.Lang != "python" || call.Kind != observe.KindCall {
		return false
	}
	dot := strings.IndexByte(call.Symbol, '.')
	if dot <= 0 {
		return false
	}
	receiver := call.Symbol[:dot]
	var bound *observe.Observation
	for i := range fi.byName[receiver] {
		a := &fi.byName[receiver][i]
		if a.Kind != observe.KindAssignment || a.Function != call.Function || a.Class != call.Class || a.Line >= call.Line {
			continue
		}
		if bound == nil || a.Line > bound.Line {
			bound = a
		}
	}
	if bound == nil || len(bound.Args) != 1 {
		return false
	}
	expr := bound.Args[0].Value
	if !strings.Contains(expr, "ClientSession(") || !strings.Contains(expr, "UnixConnector(") {
		return false
	}
	// Require parsed calls on the binding line, so names in strings or
	// comments cannot turn off the cleartext signal.
	client, unix := false, false
	for _, o := range fi.obs {
		if o.Kind != observe.KindCall || o.Line != bound.Line || o.Function != bound.Function || o.Class != bound.Class {
			continue
		}
		if o.Symbol == "aiohttp.ClientSession" {
			client = true
		}
		if o.Symbol == "aiohttp.UnixConnector" {
			unix = true
		}
	}
	return client && unix
}

// importLocal is the name an import binds in its file: the alias, else the last
// element of the path (without a Go major-version suffix).
func importLocal(imp observe.Observation) string {
	if imp.Value != "" && imp.Value != "_" && imp.Value != "." {
		return imp.Value
	}
	sym := strings.TrimSuffix(imp.Symbol, ".*")
	elems := strings.FieldsFunc(sym, func(r rune) bool { return r == '/' || r == '.' })
	if len(elems) == 0 {
		return ""
	}
	last := elems[len(elems)-1]
	if len(elems) > 1 && strings.Contains(sym, "/") && len(last) > 1 && last[0] == 'v' && strings.Trim(last[1:], "0123456789") == "" {
		last = elems[len(elems)-2]
	}
	return last
}

// forms returns the spellings of a dotted name: as written, written out
// through the imports of the file, and under each wildcard import.
func (fi *fileInfo) forms(text string) []string {
	out := []string{text}
	add := func(s string) {
		for _, x := range out {
			if x == s {
				return
			}
		}
		out = append(out, s)
	}
	dot := strings.IndexByte(text, '.')
	if dot > 0 {
		head, rest := text[:dot], text[dot:]
		for _, sym := range fi.locals[head] {
			add(sym + rest)
		}
	}
	for _, p := range fi.wild {
		add(p + "." + text)
	}
	return out
}

func (fi *fileInfo) imports2(prefixes []string) bool {
	if len(prefixes) == 0 {
		return false
	}
	found, known := fi.required[&prefixes[0]]
	if !known {
		found = fi.importsAny(prefixes)
		fi.required[&prefixes[0]] = found
	}
	return found
}

func (fi *fileInfo) importsAny(prefixes []string) bool {
	for _, imp := range fi.imports {
		for _, p := range prefixes {
			if imp.Symbol == p || strings.HasPrefix(imp.Symbol, p+".") || strings.HasPrefix(imp.Symbol, p+"/") || (strings.HasSuffix(p, ".") && strings.HasPrefix(imp.Symbol, p)) {
				return true
			}
		}
	}
	return false
}

// restated reports whether argument a of the call at index i is also reported
// as a config-key of its own (the Go reader reports a composite literal as one
// call and one config-key per field): the config-key carries it.
func (fi *fileInfo) restated(i int, a observe.Arg) bool {
	if a.Name == "" {
		return false
	}
	c := fi.obs[i]
	want := c.Symbol + "." + a.Name
	for j := i + 1; j < len(fi.obs) && j <= i+400; j++ {
		o := fi.obs[j]
		if o.Kind == observe.KindConfigKey && o.Symbol == want && o.Function == c.Function && o.Line >= c.Line {
			return true
		}
	}
	return false
}

// lastSegment is the part of a symbol after its last separator.
func lastSegment(s string) string {
	if i := strings.LastIndexAny(s, ".:/>"); i >= 0 {
		return s[i+1:]
	}
	return s
}

func fold(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '_', '-', ' ':
			return -1
		}
		return r
	}, strings.ToLower(s))
}

// test is a compiled knowledge.SignalTest.
type test struct {
	equals         []string // lower case
	tokens         map[string]bool
	re             *regexp.Regexp
	notRe          *regexp.Regexp
	schemes        map[string]bool
	identifierOnly bool
}

func compileTest(t knowledge.SignalTest) (*test, error) {
	c := &test{identifierOnly: t.IdentifierOnly}
	for _, e := range t.Equals {
		c.equals = append(c.equals, strings.ToLower(e))
	}
	if len(t.Tokens) > 0 {
		c.tokens = map[string]bool{}
		for _, k := range t.Tokens {
			c.tokens[strings.ToLower(k)] = true
		}
	}
	if t.Regex != "" {
		re, err := regexp.Compile(t.Regex)
		if err != nil {
			return nil, err
		}
		c.re = re
	}
	if t.NotRegex != "" {
		re, err := regexp.Compile(t.NotRegex)
		if err != nil {
			return nil, err
		}
		c.notRe = re
	}
	if len(t.URLSchemes) > 0 {
		c.schemes = map[string]bool{}
		for _, s := range t.URLSchemes {
			c.schemes[s] = true
		}
	}
	return c, nil
}

func unquote(s string) string {
	return strings.Trim(strings.TrimSpace(s), "\"'`")
}

func equalsOne(cand string, equals []string) bool {
	l := strings.ToLower(unquote(cand))
	for _, e := range equals {
		if strings.HasPrefix(e, "*.") {
			rest := e[1:] // ".name"
			if l == rest[1:] || strings.HasSuffix(l, rest) {
				return true
			}
			continue
		}
		if l == e {
			return true
		}
	}
	return false
}

func hasToken(cand string, tokens map[string]bool) bool {
	parts := strings.FieldsFunc(cand, func(r rune) bool {
		switch r {
		case ' ', '\t', ',', ';', ':', '|', '"', '\'', '[', ']', '(', ')', '{', '}':
			return true
		}
		return false
	})
	for _, p := range parts {
		if tokens[strings.ToLower(p)] {
			return true
		}
	}
	return false
}

// holds reports whether one candidate string satisfies every condition of the
// test, and the evidence text for it. urlOK says the candidate may be read as a
// URL (a literal string that no reader folded).
func (t *test) holds(cand string, urlOK bool, hosts []knowledge.HostClass) (string, bool) {
	ev := cand
	if len(t.equals) > 0 && !equalsOne(cand, t.equals) {
		return "", false
	}
	if t.tokens != nil && !hasToken(cand, t.tokens) {
		return "", false
	}
	if t.re != nil && !t.re.MatchString(cand) {
		return "", false
	}
	if t.notRe != nil && t.notRe.MatchString(cand) {
		return "", false
	}
	if t.schemes != nil {
		if !urlOK {
			return "", false
		}
		u, ok := parseURL(cand)
		if !ok || !t.schemes[u.scheme] {
			return "", false
		}
		if _, ex := hostExcluded(u.host, hosts); ex {
			return "", false
		}
		ev = u.display
	}
	return ev, true
}

type argTest struct {
	name  string
	index int // -1: none
	t     *test
	fixed bool
}

type pattern struct {
	p       knowledge.SignalPattern
	langs   map[string]bool
	on      map[observe.Kind]bool
	symbols map[string]bool
	suffix  map[string]bool
	keys    map[string]bool
	symRe   *regexp.Regexp
	rawRe   *regexp.Regexp
	args    []argTest
	value   *test
	hintFn  *regexp.Regexp
	hintRaw *regexp.Regexp
}

func compilePattern(p knowledge.SignalPattern) (*pattern, error) {
	c := &pattern{p: p, langs: map[string]bool{}, on: map[observe.Kind]bool{}, symbols: map[string]bool{}, suffix: map[string]bool{}, keys: map[string]bool{}}
	for _, l := range p.Languages {
		c.langs[l] = true
	}
	for _, o := range p.On {
		c.on[observe.Kind(o)] = true
	}
	for _, s := range p.Symbols {
		if strings.HasPrefix(s, "*.") {
			c.suffix[s[2:]] = true
		} else {
			c.symbols[s] = true
		}
	}
	for _, k := range p.Keys {
		if p.Fold {
			k = fold(k)
		}
		c.keys[k] = true
	}
	var err error
	if c.symRe, err = compileOpt(p.SymbolRegex); err != nil {
		return nil, err
	}
	if c.rawRe, err = compileOpt(p.RawRegex); err != nil {
		return nil, err
	}
	for _, a := range p.Args {
		t, err := compileTest(a.SignalTest)
		if err != nil {
			return nil, err
		}
		at := argTest{name: a.Name, index: -1, t: t, fixed: a.Fixed}
		if a.Index != nil {
			at.index = *a.Index
		}
		c.args = append(c.args, at)
	}
	if p.Value != nil {
		if c.value, err = compileTest(*p.Value); err != nil {
			return nil, err
		}
	}
	if p.Hint != nil {
		if c.hintFn, err = compileOpt(p.Hint.FunctionRegex); err != nil {
			return nil, err
		}
		if c.hintRaw, err = compileOpt(p.Hint.RawRegex); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func compileOpt(s string) (*regexp.Regexp, error) {
	if s == "" {
		return nil, nil
	}
	return regexp.Compile(s)
}

// hosts returns the host classes the pattern excludes.
func (p *pattern) hosts() []knowledge.HostClass { return p.p.HostSets }

// match tests the observation at index i. It returns the evidence text,
// the matched argument's line (0 when not an argument match or unknown), and
// the matched argument if any.
func (p *pattern) match(fi *fileInfo, i int) (string, int, *observe.Arg, bool) {
	o := fi.obs[i]
	if !p.langs[o.Lang] || !p.on[o.Kind] {
		return "", 0, nil, false
	}
	if !p.selects(fi, o) {
		return "", 0, nil, false
	}
	if len(p.p.RequiresImport) > 0 && !fi.imports2(p.p.RequiresImport) {
		return "", 0, nil, false
	}
	if p.rawRe != nil && !p.rawRe.MatchString(o.Raw) {
		return "", 0, nil, false
	}
	if p.hintFn != nil || p.hintRaw != nil {
		if !((p.hintFn != nil && p.hintFn.MatchString(o.Function)) || (p.hintRaw != nil && p.hintRaw.MatchString(o.Raw))) {
			return "", 0, nil, false
		}
	}
	ev := ""
	argLine := 0
	var matchedArg *observe.Arg
	switch o.Kind {
	case observe.KindDefinition:
		if p.p.Params != 0 && len(o.Args) != p.p.Params {
			return "", 0, nil, false
		}
		if p.p.NoCalls {
			for _, c := range fi.obs {
				if c.Kind == observe.KindCall && c.Function == o.Function && c.Class == o.Class && c.Line >= o.Line {
					return "", 0, nil, false
				}
			}
		}
		ev = symOr(o)
	case observe.KindCall, observe.KindAssignment:
		ev = o.Symbol
		for _, at := range p.args {
			aev, aline, marg, ok := p.matchArg(fi, i, at)
			if !ok {
				return "", 0, nil, false
			}
			if aline > 0 {
				argLine = aline
			}
			if marg != nil {
				matchedArg = marg
			}
			if o.Kind == observe.KindAssignment {
				ev = o.Symbol + " = " + aev
			} else {
				ev = o.Symbol + "(" + aev + ")"
			}
		}
	default:
		if p.value != nil {
			vev, ok := p.value.holds(o.Value, true, p.hosts())
			if !ok {
				return "", 0, nil, false
			}
			ev = fmt.Sprintf("%s = %s", symOr(o), vev)
		} else {
			ev = symOr(o)
			if o.Kind == observe.KindConfigKey && o.Value != "" {
				ev += " = " + o.Value
			}
		}
		if p.value == nil && p.rawRe != nil && o.Raw != "" {
			ev = o.Raw
		}
	}
	return clean(ev), argLine, matchedArg, true
}

func symOr(o observe.Observation) string {
	if o.Symbol != "" {
		return o.Symbol
	}
	return string(o.Kind)
}

// selects applies the symbol selectors: symbols or keys (either), and the
// symbol regex. No selector selects everything.
func (p *pattern) selects(fi *fileInfo, o observe.Observation) bool {
	if len(p.symbols) > 0 || len(p.suffix) > 0 || len(p.keys) > 0 {
		ok := false
		if o.Symbol != "" {
			for _, f := range fi.forms(o.Symbol) {
				if p.symbols[f] {
					ok = true
					break
				}
			}
			seg := lastSegment(o.Symbol)
			if !ok && p.suffix[seg] {
				ok = true
			}
			if !ok && len(p.keys) > 0 {
				if p.p.Fold {
					seg = fold(seg)
				}
				ok = p.keys[seg]
			}
		}
		if !ok {
			return false
		}
	}
	if p.symRe != nil && !p.symRe.MatchString(o.Symbol) {
		return false
	}
	return true
}

// candidates are the strings an argument may be read as.
func (fi *fileInfo) candidates(a observe.Arg) []string {
	var out []string
	switch a.Kind {
	case observe.ArgIdentifier:
		out = append(out, fi.forms(a.Value)...)
	default:
		out = append(out, a.Value)
	}
	if a.Resolved != "" {
		out = append(out, a.Resolved)
	}
	return out
}

// matchArg finds an argument that satisfies the test.
func (p *pattern) matchArg(fi *fileInfo, i int, at argTest) (string, int, *observe.Arg, bool) {
	o := fi.obs[i]
	for k, a := range o.Args {
		switch {
		case at.name != "":
			if a.Name != at.name {
				continue
			}
		case at.index >= 0:
			if k != at.index || a.Name != "" {
				continue
			}
		}
		if at.t.identifierOnly && a.Kind != observe.ArgIdentifier {
			continue
		}
		if fi.restated(i, a) && at.t.schemes != nil {
			continue
		}
		if at.fixed {
			if _, ok := fi.fixed(a, o, 0, map[string]bool{}); ok {
				// never the value itself
				argCopy := a
				if a.Name != "" {
					return a.Name + " is written in the source", a.Line, &argCopy, true
				}
				return fmt.Sprintf("argument %d is written in the source", k), a.Line, &argCopy, true
			}
			continue
		}
		urlOK := a.Kind == observe.ArgLiteral && a.LitType == observe.LitString && a.Resolved == ""
		cands := fi.candidates(a)
		for _, c := range cands {
			if ev, ok := at.t.holds(c, urlOK, p.hosts()); ok {
				argCopy := a
				if a.Name != "" {
					return a.Name + "=" + ev, a.Line, &argCopy, true
				}
				return ev, a.Line, &argCopy, true
			}
		}
	}
	return "", 0, nil, false
}
