package scan

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/config"
	"encrypinv/internal/core/trace"
)

// MatchOptions configures an Engine.
type MatchOptions struct {
	// Composite is CompositeParts (default) or CompositePrimary.
	Composite string
	// Mentions reports whole-name string matches that no binding nominated.
	Mentions bool
	// Libraries reports, for a file in which no call was classified, each
	// import of a module whose crypto APIs the knowledge base binds: one
	// unknown finding with evidence "mentioned" saying that the library is
	// used but its calls are not understood.
	Libraries bool
}

// Engine matches the observations of one file at a time against the bindings
// of an Index. It is safe for concurrent use.
type Engine struct {
	ix   *Index
	opts MatchOptions
}

// NewEngine returns an engine over ix.
func NewEngine(ix *Index, opts MatchOptions) *Engine {
	if opts.Composite == "" {
		opts.Composite = CompositeParts
	}
	return &Engine{ix: ix, opts: opts}
}

// Index returns the engine's index.
func (e *Engine) Index() *Index { return e.ix }

// outcome is what one observation came to.
type outcome struct {
	matched  bool // some binding nominated the observation
	status   string
	rule     string
	role     string // the binding's role
	kind     string
	allowed  []string
	comps    []comp // resolved: the components
	cands    []comp // ambiguous: one comp per alternative
	detail   string
	conf     string
	evidence string
	// refine marks a params-only binding: comps[0] carries only parameters and
	// waits for the earlier use of the same receiver type that it refines.
	refine bool
	// more holds the further answers of a list argument, one per element.
	more []*outcome
}

// pickArg selects the argument a binding refers to: the keyword argument with
// the given name when there is one, else the positional index (for a named
// rule, only when that position is not itself a keyword argument).
func pickArg(args []observe.Arg, name string, idx int) (observe.Arg, bool) {
	if name != "" {
		for _, a := range args {
			if a.Name == name {
				return a, true
			}
		}
		if idx >= 0 && idx < len(args) && args[idx].Name == "" {
			return args[idx], true
		}
		return observe.Arg{}, false
	}
	if idx >= 0 && idx < len(args) {
		return args[idx], true
	}
	return observe.Arg{}, false
}

// literalNameList accepts only a syntactic list/tuple of quoted names. It
// deliberately rejects variables and expressions rather than guessing them.
func literalNameList(value string) ([]string, bool) {
	s := strings.TrimSpace(value)
	if len(s) < 2 || !((s[0] == '[' && s[len(s)-1] == ']') || (s[0] == '(' && s[len(s)-1] == ')')) {
		return nil, false
	}
	s = strings.TrimSpace(s[1 : len(s)-1])
	if s == "" {
		return nil, true
	}
	var names []string
	for s != "" {
		s = strings.TrimSpace(s)
		if s == "" {
			break
		}
		quote := s[0]
		if quote != '\'' && quote != '"' {
			return nil, false
		}
		end := strings.IndexByte(s[1:], quote)
		if end < 0 {
			return nil, false
		}
		end++
		names = append(names, s[1:end])
		s = strings.TrimSpace(s[end+1:])
		if s == "" {
			break
		}
		if s[0] != ',' {
			return nil, false
		}
		s = s[1:]
	}
	return names, true
}

// fileCtx is the working state of matching one file.
type fileCtx struct {
	e           *Engine
	obs         []observe.Observation
	lang        string
	imports     []observe.Observation
	wild        []string
	callsByRaw  map[string][]int
	configCalls map[configCallKey]bool
	memo        []*outcome
	state       []uint8 // 0 new, 1 running, 2 done
	consumed    []bool
	typeFacts   map[string][]typeFact
	byLocal     map[string][]int // name an import binds -> positions in imports
	bySymbol    map[string]int   // imported path -> first position in imports
}

type configCallKey struct {
	file, symbol string
	line         int
}

type typeFact struct {
	typ  string
	line int
}

// MatchFile matches the observations of one file and returns its findings in
// observation order, unsorted and without fingerprints (Run finalises them).
// ctxTag is the walker's context tag of the file (normal, test, vendored).
// Observations of other files are tolerated but meaningless: pass one file.
func (e *Engine) MatchFile(obs []observe.Observation, ctxTag string) []finding.Finding {
	if len(obs) == 0 {
		return nil
	}
	return e.matchFile(obs).findings(ctxTag)
}

// LeadsFile returns one unmodeled-call lead per file and symbol (with its first
// line and occurrence count) over call observations with Via == "" that no
// binding matched or consumed.
func (e *Engine) LeadsFile(obs []observe.Observation) []finding.Lead {
	if len(obs) == 0 {
		return nil
	}
	return e.matchFile(obs).leads()
}

// MatchAndLeadsFile computes findings and unmodeled-call leads for one file in
// a single pass.
func (e *Engine) MatchAndLeadsFile(obs []observe.Observation, ctxTag string) ([]finding.Finding, []finding.Lead) {
	if len(obs) == 0 {
		return nil, nil
	}
	fc := e.matchFile(obs)
	return fc.findings(ctxTag), fc.leads()
}

func (fc *fileCtx) findings(ctxTag string) []finding.Finding {
	out := fc.emit(ctxTag)
	out = append(out, fc.pemFindings(contextOf(ctxTag))...)
	out = dedupe(out)
	if fc.e.opts.Libraries && len(out) == 0 {
		out = fc.libraryFallback(contextOf(ctxTag))
	}
	return out
}

func (fc *fileCtx) leads() []finding.Lead {
	type acc struct {
		file, symbol, prefix string
		line, count          int
	}
	byKey := map[string]*acc{}
	var keys []string
	for i, o := range fc.obs {
		if o.Kind != observe.KindCall || o.Via != "" {
			continue
		}
		if (fc.memo[i] != nil && fc.memo[i].matched) || fc.consumed[i] {
			continue
		}
		prefix, ok := fc.e.ix.unmodeled(o.Lang, o.Symbol, fc.imports)
		if !ok {
			continue
		}
		k := o.File + "\x00" + o.Symbol
		a := byKey[k]
		if a == nil {
			a = &acc{file: o.File, line: o.Line, symbol: o.Symbol, prefix: prefix}
			byKey[k] = a
			keys = append(keys, k)
		} else if o.Line < a.line {
			a.line = o.Line
		}
		a.count++
	}
	if len(keys) == 0 {
		return nil
	}
	leads := make([]finding.Lead, 0, len(keys))
	for _, k := range keys {
		a := byKey[k]
		leads = append(leads, finding.Lead{
			File:   a.file,
			Line:   a.line,
			Kind:   finding.LeadUnmodeledCall,
			Symbol: a.symbol,
			Count:  a.count,
			Detail: fmt.Sprintf("unmodeled call %s in namespace %s (%d call(s))", a.symbol, a.prefix, a.count),
		})
	}
	sort.Slice(leads, func(i, j int) bool {
		if leads[i].File != leads[j].File {
			return leads[i].File < leads[j].File
		}
		if leads[i].Line != leads[j].Line {
			return leads[i].Line < leads[j].Line
		}
		return leads[i].Symbol < leads[j].Symbol
	})
	return leads
}

func (e *Engine) matchFile(obs []observe.Observation) *fileCtx {
	fc := &fileCtx{
		e: e, obs: obs, lang: obs[0].Lang,
		callsByRaw:  map[string][]int{},
		configCalls: map[configCallKey]bool{},
		memo:        make([]*outcome, len(obs)),
		state:       make([]uint8, len(obs)),
		consumed:    make([]bool, len(obs)),
		typeFacts:   map[string][]typeFact{},
	}
	for i, o := range obs {
		switch o.Kind {
		case observe.KindImport:
			fc.imports = append(fc.imports, o)
			if p := wildcardPrefix(o.Symbol); p != "" {
				fc.wild = append(fc.wild, p)
			}
		case observe.KindCall:
			if o.Raw != "" {
				fc.callsByRaw[o.Raw] = append(fc.callsByRaw[o.Raw], i)
			}
			if o.Lang == "config" {
				fc.configCalls[configCallKey{o.File, o.Symbol, o.Line}] = true
			}
		}
	}
	fc.collectTypes()
	for i := range obs {
		fc.eval(i)
	}
	fc.correlate()
	return fc
}

func typeScope(o observe.Observation) string {
	fn := o.Function
	if strings.HasPrefix(o.Symbol, "self.") || strings.HasPrefix(o.Symbol, "cls.") {
		fn = ""
	}
	return o.Class + "\x00" + fn + "\x00" + o.Symbol
}

// collectTypes follows direct constructor assignments. An intervening or
// competing assignment makes the receiver unresolved rather than guessed.
func (fc *fileCtx) collectTypes() {
	type ctorCall struct {
		obs observe.Observation
		typ string
	}
	calls := map[int][]ctorCall{}
	for _, o := range fc.obs {
		if o.Kind != observe.KindCall {
			continue
		}
		if t := fc.e.ix.constructors[bindingKey(o.Lang, o.Symbol)]; t != "" {
			calls[o.Line] = append(calls[o.Line], ctorCall{obs: o, typ: t})
		}
	}
	for line := range calls {
		cs := calls[line]
		sort.Slice(cs, func(i, j int) bool { return cs[i].obs.Col < cs[j].obs.Col })
	}
	for _, o := range fc.obs {
		if o.Kind != observe.KindAssignment && o.Kind != observe.KindConstant {
			continue
		}
		var typ string
		cs := calls[o.Line]
		if len(cs) > 0 {
			start := sort.Search(len(cs), func(i int) bool { return cs[i].obs.Col >= o.Col })
			maxCol := o.Col + len(o.Raw) + 32
			for j := start; j < len(cs); j++ {
				c := cs[j].obs
				if c.Col > maxCol {
					break
				}
				if c.File == o.File && strings.Contains(o.Raw, c.Raw) {
					typ = cs[j].typ
					break
				}
			}
		}
		fc.typeFacts[typeScope(o)] = append(fc.typeFacts[typeScope(o)], typeFact{typ, o.Line})
	}
}

func (fc *fileCtx) receiverBinding(o observe.Observation) ([]knowledge.Binding, bool) {
	i := strings.LastIndexByte(o.Symbol, '.')
	if i < 1 {
		return nil, false
	}
	recv, method := o.Symbol[:i], o.Symbol[i+1:]
	if strings.HasSuffix(recv, "()") {
		if typ := fc.e.ix.constructors[bindingKey(o.Lang, strings.TrimSuffix(recv, "()"))]; typ != "" {
			bs := fc.e.ix.candidates(o.Lang, typ+"."+method, fc.wild)
			var typed []knowledge.Binding
			for _, b := range bs {
				if b.ReceiverType == typ {
					typed = append(typed, b)
				}
			}
			return typed, false
		}
	}
	keys := []string{o.Class + "\x00" + o.Function + "\x00" + recv, o.Class + "\x00\x00" + recv, "\x00\x00" + recv}
	var facts []string
	for _, key := range keys {
		if fs := fc.typeFacts[key]; len(fs) > 0 {
			for _, fact := range fs {
				if fact.line <= o.Line {
					facts = append(facts, fact.typ)
				}
			}
			if len(facts) == 0 {
				continue
			}
			break
		}
	}
	if len(facts) == 0 {
		return nil, false
	}
	typ := facts[0]
	for _, t := range facts {
		if t != typ || t == "" {
			for _, known := range facts {
				if known != "" && len(fc.e.ix.candidates(o.Lang, known+"."+method, fc.wild)) > 0 {
					return nil, true
				}
			}
			return nil, false
		}
	}
	bs := fc.e.ix.candidates(o.Lang, typ+"."+method, fc.wild)
	var typed []knowledge.Binding
	for _, b := range bs {
		if b.ReceiverType == typ {
			typed = append(typed, b)
		}
	}
	return typed, false
}

func (fc *fileCtx) eval(i int) *outcome {
	switch fc.state[i] {
	case 2:
		return fc.memo[i]
	case 1:
		return &outcome{} // a cycle cannot resolve itself
	}
	fc.state[i] = 1
	out := fc.compute(i)
	fc.memo[i], fc.state[i] = out, 2
	return out
}

func (fc *fileCtx) consumeAll(idx []int) {
	for _, j := range idx {
		fc.consumed[j] = true
	}
}

func evidenceOf(o observe.Observation) string {
	switch {
	case o.Kind == observe.KindImport:
		return "mentioned"
	case o.Kind == observe.KindConfigKey && o.Lang == "manifest":
		return "mentioned"
	case o.Lang == "config" && strings.HasPrefix(o.Symbol, config.ListPrefix):
		return "mentioned" // a list of names under a key, not a setting known to be applied
	case o.Lang == "config" && o.Kind == observe.KindConfigKey && exampleConfig(o.File):
		return "mentioned"
	}
	return "called"
}

// exampleConfig reports a file that is named as a sample, not an applied
// configuration.
func exampleConfig(file string) bool {
	base := strings.ToLower(path.Base(file))
	switch path.Ext(base) {
	case ".example", ".sample", ".dist", ".template":
		return true
	}
	return strings.Contains(base, ".example.") || strings.Contains(base, ".sample.")
}

func (fc *fileCtx) compute(i int) *outcome {
	o := fc.obs[i]
	if o.Lang == "config" && o.Kind == observe.KindConfigKey {
		if fc.configCalls[configCallKey{o.File, o.Symbol, o.Line}] {
			return &outcome{} // the call carries the decomposed list once
		}
	}
	switch {
	case o.Kind == observe.KindCall || o.Kind == observe.KindConfigKey:
	case o.Kind == observe.KindImport && fc.e.opts.Mentions:
		// An import names a library: evidence is "mentioned", never "called".
	default:
		return &outcome{}
	}
	bs := fc.e.ix.candidates(o.Lang, o.Symbol, fc.wild)
	if len(bs) == 0 && o.Kind == observe.KindCall {
		var conflict bool
		bs, conflict = fc.receiverBinding(o)
		if conflict {
			return &outcome{matched: true, status: finding.StatusUnknown, rule: "receiver-type-conflict", role: "unknown", detail: "receiver has conflicting or unresolved assigned types", conf: "low", evidence: "called"}
		}
	}
	if len(bs) == 0 {
		return &outcome{}
	}
	if o.Kind != observe.KindImport && o.Via == "" && langpkg.ImportFacts(o.Lang).Gated && fc.e.ix.exact(o.Lang, o.Symbol) && !covered(o.Symbol, fc.imports) {
		return &outcome{}
	}
	outs := make([]*outcome, 0, len(bs))
	for _, b := range bs {
		if b.Match == "member-name" && o.Kind != observe.KindCall {
			continue
		}
		if b.AnyArgPrefix != "" {
			matched := false
			for _, a := range o.Args {
				if a.Kind != observe.ArgUnknown && strings.HasPrefix(a.Value, b.AnyArgPrefix) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if b.AnyArgEquals != "" {
			matched := false
			for _, a := range o.Args {
				if a.Kind != observe.ArgUnknown && a.Value == b.AnyArgEquals {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if b.EntityFrom != nil && b.EntityFrom.Rest {
			outs = append(outs, fc.evalList(i, o, b))
			continue
		}
		outs = append(outs, fc.evalBinding(i, o, b))
	}
	if len(outs) == 0 {
		return &outcome{}
	}
	if len(outs) == 1 {
		return outs[0]
	}
	return mergeOutcomes(outs)
}

// sig identifies the answer of a component, for telling alternatives apart.
func (c comp) sig() string {
	return fmt.Sprintf("%s|%s|%d|%s|%s|%s", c.algorithm, c.mode, c.keyBits, c.curve, c.hash, c.padding)
}

// mergeOutcomes combines the outcomes of several bindings that the same symbol
// may refer to (a name imported by two wildcard imports). The same answer from
// all of them is one answer; different answers are ambiguous.
func mergeOutcomes(outs []*outcome) *outcome {
	var resolved []*outcome
	for _, o := range outs {
		if o.status == finding.StatusResolved {
			resolved = append(resolved, o)
		}
	}
	if len(resolved) == 0 {
		return outs[0]
	}
	seen := map[string]bool{}
	var distinct []*outcome
	for _, o := range resolved {
		k := primaryComp(o.comps).sig()
		if !seen[k] {
			seen[k] = true
			distinct = append(distinct, o)
		}
	}
	if len(distinct) == 1 {
		r := distinct[0]
		if len(resolved) < len(outs) {
			r.conf = lowerConf(r.conf, "low") // another binding of the symbol did not resolve
		}
		return r
	}
	amb := &outcome{
		matched: true, status: finding.StatusAmbiguous, rule: distinct[0].rule, role: distinct[0].role, kind: distinct[0].kind,
		conf: "low", evidence: distinct[0].evidence,
	}
	var rules []string
	for _, o := range distinct {
		c := primaryComp(o.comps)
		amb.cands = append(amb.cands, c)
		rules = append(rules, o.rule)
	}
	amb.detail = "the symbol belongs to more than one binding: " + strings.Join(rules, ", ")
	return amb
}

var confRank = map[string]int{"high": 0, "medium": 1, "low": 2}

// lowerConf returns the weaker of two confidences.
func lowerConf(a, b string) string {
	if confRank[b] > confRank[a] {
		return b
	}
	return a
}

func unknownOutcome(b knowledge.Binding, o observe.Observation, detail string) *outcome {
	return &outcome{
		matched: true, status: finding.StatusUnknown, rule: b.ID, role: b.Role, kind: b.OperationKind,
		detail: detail, conf: "low", evidence: evidenceOf(o),
	}
}

// evalList reads each element of a list argument on its own. Every element that
// resolves is reported; the ones that do not are gathered into one unknown
// answer that names them, so nothing enabled is silently dropped.
func (fc *fileCtx) evalList(i int, o observe.Observation, b knowledge.Binding) *outcome {
	ref := *b.EntityFrom
	args := argsOf(o)
	var outs []*outcome
	var unread []string
	enabled := 0
	for k := ref.Arg; k >= 0 && k < len(args); k++ {
		a := args[k]
		if a.Name != "" || hasAnyPrefix(a.Value, ref.DropPrefixes) {
			continue
		}
		for _, p := range ref.TrimPrefixes {
			a.Value = strings.TrimPrefix(a.Value, p)
		}
		enabled++
		one := o
		one.Kind, one.Args = observe.KindCall, []observe.Arg{a}
		bb, r := b, ref
		r.Arg, r.Rest = 0, false
		bb.EntityFrom = &r
		out := fc.evalBinding(i, one, bb)
		out.evidence = evidenceOf(o)
		if out.status == finding.StatusUnknown {
			unread = append(unread, clip(a.Value, "?"))
			continue
		}
		outs = append(outs, out)
	}
	if len(unread) > 0 {
		outs = append(outs, unknownOutcome(b, o, fmt.Sprintf("%d list entries not recognised", len(unread))))
	}
	if len(outs) == 0 {
		if enabled == 0 && len(args) > ref.Arg {
			return &outcome{} // every entry disables something
		}
		return unknownOutcome(b, o, "the list could not be read")
	}
	head := outs[0]
	head.more = outs[1:]
	return head
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// evalBinding applies one binding to one observation. A binding either states
// that the algorithm is unknown (unknownBinding) or names an entity, directly,
// from an argument, or as a list of candidates (bindingComps); the facts the
// call adds (applyEntityFacts, applyStates, applyParams) then complete it.
func (fc *fileCtx) evalBinding(i int, o observe.Observation, b knowledge.Binding) *outcome {
	if b.UnknownReason != "" {
		return fc.unknownBinding(o, b)
	}
	args := argsOf(o)
	out := &outcome{matched: true, status: finding.StatusResolved, rule: b.ID, role: b.Role, kind: b.OperationKind, conf: "high", evidence: evidenceOf(o)}
	comps, res, alts, details, early := fc.bindingComps(i, o, b, args, out)
	if early != nil {
		return early
	}
	if len(comps) == 0 {
		return unknownOutcome(b, o, "the entity has no components")
	}
	ti := primaryIndex(comps)
	applyEntityFacts(comps, ti, res)
	fc.applyStates(comps, ti, b.States)
	fc.applyParams(i, b, args, comps, alts, ti)
	if alts != nil {
		if fc.candidatesOutcome(out, alts) {
			return out
		}
		comps = alts[0]
	}
	for k := range comps {
		if comps[k].derived {
			out.conf = lowerConf(out.conf, "medium")
		}
	}
	out.comps = comps
	out.detail = strings.Join(details, "; ")
	return out
}

// unknownBinding is the outcome of a binding that says the algorithm is not
// known: the operation is, and the allowed algorithms are listed if the code
// passes a literal list of them.
func (fc *fileCtx) unknownBinding(o observe.Observation, b knowledge.Binding) *outcome {
	out := unknownOutcome(b, o, b.UnknownReason)
	if b.Match == "member-name" {
		out.detail = "possible operation inferred from the exact call name; " + out.detail
		out.conf = "low"
	} else {
		out.conf = "high" // the operation is known; only its algorithm is unknown
	}
	if ref := b.AllowedFrom; ref != nil {
		if arg, ok := pickArg(argsOf(o), ref.Name, ref.Arg); ok {
			if names, ok := literalNameList(arg.Value); ok {
				for _, name := range names {
					if entity, found := fc.lookupName(ref.Parse, name); found {
						out.allowed = append(out.allowed, entity.ID)
					} else {
						out.detail += "; allowlist entry " + name + " is unresolved"
					}
				}
				sort.Strings(out.allowed)
				out.allowed = slices.Compact(out.allowed)
			} else {
				out.detail += "; allowlist expression is dynamic or not a literal list"
			}
		}
	}
	return out
}

// bindingComps finds the components a binding stands for: one expansion per
// candidate entity (alts), the parameters only (refined later), the entity the
// binding names, or the entity an argument names. A non-nil early outcome ends
// the evaluation (the binding cannot be applied).
func (fc *fileCtx) bindingComps(i int, o observe.Observation, b knowledge.Binding, args []observe.Arg, out *outcome) (comps []comp, res *entRes, alts [][]comp, details []string, early *outcome) {
	ix := fc.e.ix
	switch {
	case len(b.EntityCandidates) > 0:
		for _, id := range b.EntityCandidates {
			if e, ok := ix.kb.Entity(id); ok {
				alts = append(alts, ix.expand(e, b.Role))
			}
		}
		if len(alts) < 2 {
			return nil, nil, nil, nil, unknownOutcome(b, o, "the binding lists fewer than two known candidates")
		}
		return alts[0], nil, alts, nil, nil
	case b.ParamsOnly:
		out.refine = true
		return []comp{{role: b.Role}}, nil, nil, nil, nil
	case b.Entity != "":
		ent, ok := ix.kb.Entity(b.Entity)
		if !ok { // the loader rejects this; stay safe
			return nil, nil, nil, nil, unknownOutcome(b, o, "binding names an unknown entity "+b.Entity)
		}
		return ix.expand(ent, b.Role), nil, nil, nil, nil
	}
	res, details, early = fc.entityFromArgument(i, o, b, args, out)
	if early != nil {
		return nil, nil, nil, nil, early
	}
	role := b.Role
	if b.EntityFrom.Parse == "cng-id" {
		role = roleOfType(res.ent.Type, role)
		out.role = role
	}
	return ix.expand(res.ent, role), res, nil, details, nil
}

// entityFromArgument names the entity from the argument the binding points at,
// from the binding's fallback family when the argument cannot be resolved, or
// from its default when the argument is absent. The notes say which happened.
func (fc *fileCtx) entityFromArgument(i int, o observe.Observation, b knowledge.Binding, args []observe.Arg, out *outcome) (res *entRes, details []string, early *outcome) {
	ix := fc.e.ix
	ref := b.EntityFrom
	var v argVal
	arg, ok := pickArg(args, ref.Name, ref.Arg)
	if ok {
		v = fc.value(i, arg)
		if ref.Prefix != "" {
			for k := range v.names {
				// a protocol prefix completes a bare version number ("1.2")
				if ref.Parse == "protocol" && (v.names[k] == "" || v.names[k][0] < '0' || v.names[k][0] > '9') {
					continue
				}
				v.names[k] = ref.Prefix + v.names[k]
			}
		}
		var why string
		res, why = fc.entityFrom(i, ref.Parse, v)
		if res == nil {
			why = fmt.Sprintf("%s of %s: %s", argLabel(ref.Name, ref.Arg), o.Symbol, why)
			fam, known := ix.kb.Entity(ref.Fallback)
			if !known {
				return nil, nil, unknownOutcome(b, o, why)
			}
			res = &entRes{ent: fam, derived: true, notes: []string{why + "; reported as " + fam.ID}}
		}
	} else {
		def, known := ix.kb.Entity(ref.Default)
		if !known {
			// the source line is not quoted: it may hold a secret
			return nil, nil, unknownOutcome(b, o, fmt.Sprintf("%s is not present in the call to %s", argLabel(ref.Name, ref.Arg), o.Symbol))
		}
		res = &entRes{ent: def, derived: true, notes: []string{fmt.Sprintf("%s is the library default; the code does not state it", def.ID)}}
	}
	if res.bare && b.DefaultMode != "" && res.mode == nil && res.ent.Type == "block-cipher" {
		if m, ok := ix.kb.Entity(b.DefaultMode); ok {
			res.mode = &m
			res.notes = append(res.notes, fmt.Sprintf("mode %s is the library default for a bare algorithm name; the code does not state it", m.ID))
		}
	}
	if v.prov != "" {
		details = append(details, fmt.Sprintf("%q via %s", v.names[0], v.prov))
	}
	details = append(details, res.notes...)
	if res.derived {
		out.conf = lowerConf(out.conf, "medium")
	}
	return res, details, nil
}

// primaryIndex is the index of the primary component (the last one marked
// primary, else the first).
func primaryIndex(comps []comp) int {
	ti := 0
	for k, c := range comps {
		if c.primary {
			ti = k
		}
	}
	return ti
}

// applyEntityFacts adds what the named entity carries (mode, hash, padding,
// key size) to the primary component where the component does not state it.
func applyEntityFacts(comps []comp, ti int, res *entRes) {
	if res == nil {
		return
	}
	t := &comps[ti]
	if res.mode != nil && t.mode == "" {
		t.mode = res.mode.ID
		t.extra = append(t.extra, *res.mode)
	}
	if res.hash != nil && t.hash == "" {
		t.hash = res.hash.ID
		t.extra = append(t.extra, *res.hash)
	}
	if res.padding != "" && t.padding == "" {
		t.padding = res.padding
	}
	if res.keyBits != 0 && t.keyBits == 0 {
		t.keyBits = res.keyBits
	}
}

// applyStates adds the key size, mode and hash a binding states as its own
// defaults, where the component does not have them.
func (fc *fileCtx) applyStates(comps []comp, ti int, st *knowledge.Stated) {
	if st == nil {
		return
	}
	ix := fc.e.ix
	t := &comps[ti]
	if t.keyBits == 0 {
		t.keyBits = st.KeyBits
	}
	if e, ok := ix.kb.Entity(st.Mode); ok && t.mode == "" {
		t.mode = e.ID
		t.extra = append(t.extra, e)
	}
	if e, ok := ix.kb.Entity(st.Hash); ok && t.hash == "" {
		t.hash = e.ID
		t.extra = append(t.extra, e)
	}
}

// applyParams reads the call's parameter arguments (key size, iterations, ...)
// into the primary component, or into that of every candidate.
func (fc *fileCtx) applyParams(i int, b knowledge.Binding, args []observe.Arg, comps []comp, alts [][]comp, ti int) {
	for _, pr := range b.Params {
		a, ok := pickArg(args, pr.Name, pr.Arg)
		if !ok {
			continue
		}
		v := fc.value(i, a)
		if alts != nil {
			for k := range alts {
				fc.applyParam(i, &alts[k][primaryIndex(alts[k])], pr, v)
			}
			continue
		}
		fc.applyParam(i, &comps[ti], pr, v)
	}
}

// candidatesOutcome collects the distinct primary components of the candidate
// expansions. With two or more the outcome is ambiguous and the evaluation is
// over (true); with one the caller goes on with the first expansion.
func (fc *fileCtx) candidatesOutcome(out *outcome, alts [][]comp) bool {
	seen := map[string]bool{}
	for _, alt := range alts {
		c := primaryComp(alt)
		if !seen[c.sig()] {
			seen[c.sig()] = true
			out.cands = append(out.cands, c)
		}
	}
	if len(out.cands) >= 2 {
		out.status, out.conf = finding.StatusAmbiguous, "low"
		out.detail = joinNonEmpty(out.detail, "the call does not say which of these it is")
		return true
	}
	out.cands = nil
	return false
}

func argLabel(name string, idx int) string {
	if name != "" {
		return fmt.Sprintf("argument %q", name)
	}
	return fmt.Sprintf("argument %d", idx)
}

func clip(raw, fallback string) string {
	if raw != "" {
		return raw
	}
	return fallback
}

// applyParam reads one parameter of the call into a component.
func (fc *fileCtx) applyParam(i int, c *comp, pr knowledge.ParamRule, v argVal) {
	ix := fc.e.ix
	note := func(format string, a ...any) {
		c.notes = append(c.notes, fmt.Sprintf(format, a...))
		c.derived = true
	}
	switch pr.As {
	case "key-bits", "key-bytes":
		if !v.hasNum || v.num <= 0 {
			note("%s is not a literal or a resolved constant", pr.As)
			return
		}
		bits := int(v.num)
		if pr.As == "key-bytes" {
			bits *= 8
		}
		if c.keyBits == 0 {
			c.keyBits = bits
		}
		if v.prov != "" {
			c.notes = append(c.notes, fmt.Sprintf("%s %s via %s", pr.As, v.names[0], v.prov))
		}
	case "mode", "padding", "hash", "curve":
		parse := pr.Parse
		if parse == "" {
			parse = "name"
		}
		r, why := fc.entityFrom(i, parse, v)
		if r == nil {
			note("%s: %s", pr.As, why)
			return
		}
		e := r.ent
		switch pr.As {
		case "mode":
			if !ix.isMode(e) {
				note("mode: %q is not a mode of operation", e.ID)
			} else if c.mode == "" {
				c.mode = e.ID
				c.extra = append(c.extra, e)
			}
		case "padding":
			if e.Type != "padding" {
				note("padding: %q is not a padding scheme", e.ID)
			} else if c.padding == "" {
				c.padding = e.ID
			}
		case "hash":
			if e.Type != "hash" && e.Type != "xof" {
				note("hash: %q is not a hash", e.ID)
			} else if c.hash == "" {
				c.hash = e.ID
			}
		case "curve":
			if e.Type != "curve" {
				note("curve: %q is not a curve", e.ID)
			} else if c.curve == "" {
				c.curve = e.ID
			}
		}
	case "iterations":
		if v.hasNum && v.num > 0 && c.iterations == 0 {
			c.iterations = int(v.num)
		}
		fallthrough
	default:
		val := v.text
		if len(v.names) > 0 && v.prov != "" {
			val = v.names[0]
		}
		c.notes = append(c.notes, fmt.Sprintf("%s=%s", pr.As, val))
	}
}

// correlate gives a mode of operation its cipher. A call that names only a
// mode (GCM, CBC) takes the block cipher an earlier call of the same function
// named (the call that created the cipher is folded into the mode finding, so
// the use is reported once). Without a cipher the mode is unknown; with two
// different ciphers in reach it is ambiguous.
func (fc *fileCtx) correlate() {
	fc.refine()
	fc.modes()
	fc.absorbRestated()
	fc.absorbParamSpecs()
}

// recvOf is the receiver type of a method symbol: everything before the last dot.
func recvOf(sym string) string {
	if i := strings.LastIndexByte(sym, '.'); i > 0 {
		return sym[:i]
	}
	return ""
}

// refine gives a params-only call (initialize(1024)) the earlier use of the
// same receiver type in the same function that it refines (getInstance("RSA")).
// The earlier finding is folded into the refined one, reported at the refining
// call's line. Without a candidate the call is unknown; with candidates of
// different answers it is ambiguous.
func (fc *fileCtx) refine() {
	// the readings of one group (a value that may be one of several) refine the
	// same earlier use, never each other
	usedBy := map[int]string{}
	for i, out := range fc.memo {
		if out == nil || !out.matched || !out.refine || fc.consumed[i] {
			continue
		}
		o := fc.obs[i]
		recv := recvOf(o.Symbol)
		pc := out.comps[0]
		var order []int
		seen := map[string]bool{}
		for j := i - 1; j >= 0; j-- {
			p := fc.memo[j]
			if p == nil || !p.matched || p.refine || p.status != finding.StatusResolved ||
				(fc.consumed[j] && (o.Group == "" || usedBy[j] != o.Group)) || (o.Group != "" && fc.obs[j].Group == o.Group) ||
				fc.obs[j].Function != o.Function || len(p.comps) != 1 || recv == "" || recvOf(fc.obs[j].Symbol) != recv {
				continue
			}
			k := p.comps[0].sig()
			if seen[k] {
				continue
			}
			seen[k] = true
			order = append(order, j)
		}
		merge := func(c comp) comp {
			if c.keyBits == 0 {
				c.keyBits = pc.keyBits
			}
			if c.iterations == 0 {
				c.iterations = pc.iterations
			}
			if c.curve == "" {
				c.curve = pc.curve
			}
			if c.hash == "" {
				c.hash = pc.hash
			}
			if c.mode == "" {
				c.mode = pc.mode
				c.extra = append(c.extra, pc.extra...)
			}
			if c.padding == "" {
				c.padding = pc.padding
			}
			c.notes = append(append([]string(nil), c.notes...), pc.notes...)
			c.derived = true
			return c
		}
		switch len(order) {
		case 0:
			out.status, out.comps, out.conf = finding.StatusUnknown, nil, "low"
			out.detail = fmt.Sprintf("%s refines an earlier use of %s, and none is in %s", o.Symbol, recv, funcLabel(o.Function))
		case 1:
			j := order[0]
			out.comps = []comp{merge(fc.memo[j].comps[0])}
			out.conf = lowerConf(fc.memo[j].conf, "medium")
			out.detail = joinNonEmpty(out.detail, fmt.Sprintf("refines %s from line %d", fc.obs[j].Symbol, fc.obs[j].Line))
			fc.consumed[j], usedBy[j] = true, o.Group
		default:
			out.status, out.comps, out.conf = finding.StatusAmbiguous, nil, "low"
			var names []string
			for _, j := range order {
				out.cands = append(out.cands, merge(fc.memo[j].comps[0]))
				names = append(names, fmt.Sprintf("%s (line %d)", primaryComp(fc.memo[j].comps).algorithm, fc.obs[j].Line))
			}
			out.detail = fmt.Sprintf("%s may refine any of %s", o.Symbol, strings.Join(names, ", "))
		}
		if out.status == finding.StatusResolved {
			out.refine = false
		}
	}
}

// absorbRestated drops a call that sits inside another call of the same
// function and reports the same answer in the same role (bcrypt.hashpw(pw,
// bcrypt.gensalt())): it restates the use the enclosing call already reports.
func (fc *fileCtx) absorbRestated() {
	for j, p := range fc.memo {
		if p == nil || !p.matched || p.status != finding.StatusResolved || fc.consumed[j] || p.refine || len(p.comps) != 1 || fc.obs[j].Raw == "" {
			continue
		}
		for i := j - 1; i >= 0; i-- {
			q := fc.memo[i]
			if q == nil || !q.matched || q.status != finding.StatusResolved || fc.consumed[i] || len(q.comps) != 1 ||
				fc.obs[i].Function != fc.obs[j].Function || fc.obs[i].Raw == fc.obs[j].Raw || fc.obs[i].Line > fc.obs[j].Line ||
				fc.obs[j].Line-fc.obs[i].Line > 20 {
				continue
			}
			if strings.Contains(fc.obs[i].Raw, fc.obs[j].Raw) && q.comps[0].sig() == p.comps[0].sig() && q.comps[0].role == p.comps[0].role {
				fc.consumed[j] = true
				break
			}
		}
	}
}

// absorbParamSpecs folds standalone Java parameter-spec constructors
// (PBEKeySpec, PBEParameterSpec, ECGenParameterSpec) into a matching
// cryptographic operation in the same function so parameters are kept without
// emitting duplicate findings.
func (fc *fileCtx) absorbParamSpecs() {
	isParamSpec := func(sym string) bool {
		return strings.HasSuffix(sym, ".PBEKeySpec") ||
			strings.HasSuffix(sym, ".PBEParameterSpec") ||
			strings.HasSuffix(sym, ".ECGenParameterSpec")
	}
	for j, p := range fc.memo {
		if p == nil || !p.matched || p.status != finding.StatusResolved || fc.consumed[j] || p.refine || len(p.comps) != 1 {
			continue
		}
		sym := fc.obs[j].Symbol
		if !isParamSpec(sym) {
			continue
		}
		pc := p.comps[0]
		var matchIdx = -1
		ambig := false
		for i, q := range fc.memo {
			if i == j || q == nil || !q.matched || q.status != finding.StatusResolved || fc.consumed[i] || q.refine || len(q.comps) != 1 {
				continue
			}
			if fc.obs[i].Function != fc.obs[j].Function || isParamSpec(fc.obs[i].Symbol) {
				continue
			}
			qc := q.comps[0]
			switch {
			case strings.HasSuffix(sym, ".ECGenParameterSpec") && pc.ent.Type == "curve":
				if qc.ent.ID == "EC" || qc.ent.ID == "ECC" || qc.ent.ID == "ECDSA" || qc.ent.ID == "ECDH" {
					if matchIdx >= 0 {
						ambig = true
					}
					matchIdx = i
				}
			case (strings.HasSuffix(sym, ".PBEKeySpec") || strings.HasSuffix(sym, ".PBEParameterSpec")) && pc.iterations > 0:
				if qc.role == "kdf" {
					if matchIdx >= 0 {
						ambig = true
					}
					matchIdx = i
				}
			}
		}
		if matchIdx < 0 || ambig {
			continue
		}
		qc := &fc.memo[matchIdx].comps[0]
		if strings.HasSuffix(sym, ".ECGenParameterSpec") && qc.curve == "" {
			qc.curve = pc.algorithm
			qc.derived = true
		} else if pc.iterations > 0 && qc.iterations == 0 {
			qc.iterations = pc.iterations
			qc.derived = true
		}
		fc.consumed[j] = true
	}
}

// modes gives a mode of operation its cipher.
func (fc *fileCtx) modes() {
	for i, out := range fc.memo {
		if out == nil || !out.matched || out.status != finding.StatusResolved || fc.consumed[i] ||
			len(out.comps) != 1 || !out.comps[0].modeOnly() {
			continue
		}
		o := fc.obs[i]
		var order []int
		seen := map[string]bool{}
		for j := i - 1; j >= 0; j-- {
			p := fc.memo[j]
			if p == nil || !p.matched || p.status != finding.StatusResolved || fc.consumed[j] ||
				fc.obs[j].Function != o.Function || len(p.comps) != 1 {
				continue
			}
			c := p.comps[0]
			if c.ent.Type != "block-cipher" || c.mode != "" || c.algorithm == "" || seen[c.algorithm] {
				continue
			}
			seen[c.algorithm] = true
			order = append(order, j)
		}
		mc := out.comps[0]
		switch len(order) {
		case 0:
			out.status = finding.StatusUnknown
			out.comps = nil
			out.conf = "low"
			out.detail = fmt.Sprintf("mode %s: no block cipher was created earlier in %s", mc.mode, funcLabel(o.Function))
		case 1:
			j := order[0]
			cc := fc.memo[j].comps[0]
			mc.algorithm, mc.keyBits = cc.algorithm, cc.keyBits
			mc.extra = append(mc.extra, cc.ent)
			mc.derived = true
			out.comps = []comp{mc}
			out.conf = lowerConf(out.conf, "medium")
			out.detail = joinNonEmpty(out.detail, fmt.Sprintf("cipher %s from line %d", cc.algorithm, fc.obs[j].Line))
			fc.consumed[j] = true
		default:
			out.status = finding.StatusAmbiguous
			out.comps = nil
			out.conf = "low"
			var names []string
			for _, j := range order {
				cc := fc.memo[j].comps[0]
				cand := mc
				cand.algorithm, cand.keyBits = cc.algorithm, cc.keyBits
				cand.extra = append(append([]knowledge.Entity(nil), mc.extra...), cc.ent)
				out.cands = append(out.cands, cand)
				names = append(names, fmt.Sprintf("%s (line %d)", cc.algorithm, fc.obs[j].Line))
			}
			out.detail = fmt.Sprintf("mode %s may belong to any of %s", mc.mode, strings.Join(names, ", "))
		}
	}
}

func funcLabel(f string) string {
	if f == "" {
		return "this scope"
	}
	return "function " + f
}

func joinNonEmpty(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "; ")
}

// fieldOfComposite reports whether the config-key observation i is a field of a
// composite-literal call observation that a binding nominated (the Go reader
// reports a literal both as one call and as one config-key per field; the
// call wins).
func (fc *fileCtx) fieldOfComposite(i int) bool {
	o := fc.obs[i]
	if o.Kind != observe.KindConfigKey {
		return false
	}
	dot := strings.LastIndexByte(o.Symbol, '.')
	if dot <= 0 {
		return false
	}
	typ, field := o.Symbol[:dot], o.Symbol[dot+1:]
	for j := i - 1; j >= 0 && i-j <= maxCompositeReach; j-- {
		p := fc.obs[j]
		if p.Kind != observe.KindCall || p.Symbol != typ || p.Function != o.Function || p.Line > o.Line {
			continue
		}
		for _, a := range p.Args {
			if a.Name == field {
				return fc.memo[j] != nil && fc.memo[j].matched
			}
		}
	}
	return false
}

// maxCompositeReach bounds how far back a config-key looks for its literal.
const maxCompositeReach = 4000

func contextOf(tag string) string {
	switch tag {
	case "test", "vendored":
		return tag
	}
	return "security"
}

// emit turns the outcomes into findings.
func (fc *fileCtx) emit(ctxTag string) []finding.Finding {
	ix := fc.e.ix
	cx := contextOf(ctxTag)
	var fs []finding.Finding
	var groups []*groupAcc
	groupAt := map[string]*groupAcc{}
	for i, o := range fc.obs {
		out := fc.memo[i]
		if out == nil || !out.matched || fc.consumed[i] || fc.fieldOfComposite(i) {
			continue
		}
		first := len(fs)
		for _, out := range append([]*outcome{out}, out.more...) {
			conf := out.conf
			if o.MaxConfidence != "" {
				conf = lowerConf(conf, o.MaxConfidence)
			}
			base := finding.Finding{
				Rule: out.rule, File: o.File, Line: o.Line, Col: o.Col, Function: o.Function,
				Kind: out.kind, AllowedAlgorithms: out.allowed, Evidence: out.evidence, Context: cx, Status: out.status, Confidence: conf,
			}
			base.Trace = append([]trace.Step(nil), o.Trace...)
			if len(base.Trace) == 0 || base.Trace[len(base.Trace)-1].Kind != "crypto-call" {
				base.Trace = trace.Append(base.Trace, trace.Step{File: o.File, Line: o.Line, Kind: string(o.Kind), Symbol: o.Symbol})
			}
			switch out.status {
			case finding.StatusUnknown:
				base.Role = out.role
				base.Detail = joinNonEmpty(out.detail, o.Via)
				if len(out.allowed) > 0 {
					base.Flags = ix.possibleFlags(out.allowed)
				}
				fs = append(fs, base)
			case finding.StatusAmbiguous:
				base.Role = out.role
				base.Detail = joinNonEmpty(out.detail, o.Via)
				sets := make([][]string, 0, len(out.cands))
				for _, c := range out.cands {
					sets = append(sets, ix.flagsOf(c))
				}
				base.Flags = commonFlags(sets)
				for _, c := range out.cands {
					alg := c.algorithm
					if alg == "" {
						alg = c.ent.ID
					}
					base.Candidates = append(base.Candidates, finding.Candidate{
						Algorithm: alg, Mode: c.mode, KeyBits: c.keyBits, Curve: c.curve, Hash: c.hash,
					})
				}
				fs = append(fs, base)
			default:
				comps := out.comps
				if fc.e.opts.Composite == CompositePrimary && len(comps) > 1 {
					for _, c := range comps {
						if c.primary {
							comps = []comp{c}
							break
						}
					}
				}
				for _, c := range comps {
					f := ix.toFinding(c)
					f.Rule, f.File, f.Line, f.Col, f.Function = base.Rule, base.File, base.Line, base.Col, base.Function
					f.Evidence, f.Context, f.Confidence = base.Evidence, base.Context, conf
					f.Trace = append([]trace.Step(nil), base.Trace...)
					if c.role == "" || out.role == "decrypt" {
						f.Role = out.role
					}
					var d []string
					if c.from != "" {
						d = append(d, "part of "+c.from)
					}
					if out.detail != "" {
						d = append(d, out.detail)
					}
					d = append(d, c.notes...)
					if o.Via != "" {
						d = append(d, o.Via)
					}
					f.Detail = strings.Join(d, "; ")
					if o.MaxConfidence != "" {
						f.Confidence = lowerConf(f.Confidence, o.MaxConfidence)
					}
					fs = append(fs, f)
				}
			}
		}
		if o.Group != "" {
			g := groupAt[o.Group]
			if g == nil {
				g = &groupAcc{}
				groupAt[o.Group] = g
				groups = append(groups, g)
			}
			g.members = append(g.members, groupMember{via: o.Via, lo: first, hi: len(fs)})
		}
	}
	fs = mergeGroups(fs, groups)
	fs = append(fs, fc.mentions(cx)...)
	return fs
}

// mentions reports dependency names by default, because a manifest entry is
// evidence of presence. With --mentions it also reports whole-name matches of
// other strings nobody nominated. It never turns presence into API usage.
func (fc *fileCtx) mentions(cx string) []finding.Finding {
	ix := fc.e.ix
	var fs []finding.Finding
	for i, o := range fc.obs {
		if fc.memo[i] != nil && fc.memo[i].matched {
			continue
		}
		var name string
		switch o.Kind {
		case observe.KindLiteral, observe.KindConstant, observe.KindConfigKey:
			if !fc.e.opts.Mentions {
				continue
			}
			name = o.Value
		case observe.KindDependency:
			name = o.Symbol
		default:
			continue
		}
		if name == "" || len(name) > 128 {
			continue
		}
		e, ok := ix.kb.Resolve(name)
		if !ok {
			continue
		}
		c := comp{ent: e}
		c.algorithm, c.keyBits, c.padding = ix.family(e)
		f := ix.toFinding(c)
		if o.Kind == observe.KindDependency {
			f.Primitive = "library"
		}
		f.Rule = "mention." + string(o.Kind)
		f.File, f.Line, f.Col, f.Function = o.File, o.Line, o.Col, o.Function
		f.Evidence, f.Context, f.Confidence = "mentioned", cx, "low"
		f.Detail = fmt.Sprintf("the string %q is the whole name of %s", name, e.ID)
		fs = append(fs, f)
	}
	return fs
}

// dedupe drops findings that repeat another one's place and content (the same
// use reached through two observations).
func dedupe(fs []finding.Finding) []finding.Finding {
	seen := map[string]bool{}
	out := fs[:0]
	for _, f := range fs {
		var cands []string
		for _, c := range f.Candidates {
			cands = append(cands, fmt.Sprintf("%s/%s/%d/%s/%s", c.Algorithm, c.Mode, c.KeyBits, c.Curve, c.Hash))
		}
		sort.Strings(cands)
		k := fmt.Sprintf("%s|%d|%d|%s|%s|%s|%d|%s|%s|%s|%s|%s|%s", f.File, f.Line, f.Col, f.Function, f.Algorithm, f.Mode, f.KeyBits, f.Curve, f.Hash, f.Padding, f.Role, f.Status, strings.Join(cands, ","))
		if f.Status == finding.StatusUnknown {
			k += "|" + f.Detail
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}
