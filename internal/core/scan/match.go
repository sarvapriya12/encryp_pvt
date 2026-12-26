package scan

import (
	"fmt"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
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
	// unknownNames holds raw algorithm-position names that failed lookup, in memory only.
	unknownNames []string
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
