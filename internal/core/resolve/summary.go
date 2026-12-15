package resolve

import (
	"strings"

	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/trace"
)

// ArgRead names one argument of a sink call that the knowledge base reads:
// the keyword Name when the call uses it, else the positional index Arg
// (Arg is -1 for a keyword-only parameter).
type ArgRead struct {
	Arg  int
	Name string
}

// Sinks tells the package which calls are known sinks. The scanner implements
// it over the bindings of the knowledge base; nothing in this package knows a
// library function.
type Sinks interface {
	// Reads returns the arguments the bindings of (lang, symbol) read, or nil
	// when the symbol is not bound.
	Reads(lang, symbol string, wildcards ...string) []ArgRead
}

// pickArg selects the argument a read refers to, like the engine does: the
// keyword argument with the given name when there is one, else the positional
// index (for a named read only when that position is not itself a keyword
// argument). It returns the index into args.
func pickArg(args []observe.Arg, name string, idx int) (int, bool) {
	if name != "" {
		for i, a := range args {
			if a.Name == name {
				return i, true
			}
		}
		if idx >= 0 && idx < len(args) && args[idx].Name == "" {
			return idx, true
		}
		return 0, false
	}
	if idx >= 0 && idx < len(args) {
		return idx, true
	}
	return 0, false
}

// Flow says that parameter ParamIdx of a definition is passed unchanged as
// argument ArgIdx of a sink call inside it.
type Flow struct {
	ArgIdx   int
	ParamIdx int
}

// SinkCall is a call inside a definition that a parameter flows into.
type SinkCall struct {
	Obs   observe.Observation
	Flows []Flow
	Hops  int
	Trace []trace.Step
}

// Def is a function or method definition of the repository.
type Def struct {
	Lang, File string
	Line, Col  int
	Name       string
	Class      string
	Method     bool
	Static     bool
	Function   string // what calls inside the body report as Function
	Params     []string
	// Sinks are the sink calls of the body that a parameter flows into; a
	// definition with at least one is a wrapper.
	Sinks         []SinkCall
	Calls         []observe.Observation
	ComposedCalls map[[2]int]bool
	Assigned      map[string]bool
	Exhausted     bool

	q string // dotted qualified name, for matching call symbols
	// dir is the directory of the file (Go package match), slash path.
	dir string
	// callSites counts the distinct call forms that reach the definition.
	callSites int
}

// IsWrapper reports whether a parameter of the definition flows into a sink.
func (d *Def) IsWrapper() bool { return len(d.Sinks) > 0 }

// Const is a constant with a literal value or env setting seen in a file.
type Const struct {
	Lang, File string
	Line       int
	Class      string
	Name       string
	Value      string
	Env        *observe.EnvSetting
	// Local marks a constant declared inside a function: other files cannot
	// see it.
	Local bool

	q   string
	dir string
}

// calledName is one distinct call form seen in a file.
type calledName struct {
	Symbol, Class, Function string
	// Line is kept for Java only: it tells which overload the call is in.
	Line int
}

// FileSummary is what the first pass keeps of one file: its definitions and
// which of them are wrappers, its constants and the call forms it contains.
type FileSummary struct {
	File, Lang string
	Defs       []*Def
	Consts     []Const
	Calls      []calledName
	Imports    []observe.Observation
}

// Summarize builds the summary of one file from its observations.
func Summarize(file, lang string, obs []observe.Observation, sinks Sinks) *FileSummary {
	fs := &FileSummary{File: file, Lang: lang}
	type fkey struct{ fn, class string }
	calls := map[fkey][]int{}
	assigned := map[fkey]map[string]bool{}
	seen := map[calledName]bool{}
	wild := wildcards(obs)
	for i, o := range obs {
		switch o.Kind {
		case observe.KindCall:
			k := fkey{o.Function, o.Class}
			calls[k] = append(calls[k], i)
			cn := calledName{Symbol: o.Symbol, Class: o.Class, Function: o.Function}
			if langpkg.ResolveFacts(o.Lang).Overloads {
				cn.Line = o.Line
			}
			if !seen[cn] {
				seen[cn] = true
				fs.Calls = append(fs.Calls, cn)
			}
		case observe.KindAssignment:
			k := fkey{o.Function, o.Class}
			if assigned[k] == nil {
				assigned[k] = map[string]bool{}
			}
			assigned[k][o.Symbol] = true
		case observe.KindImport:
			fs.Imports = append(fs.Imports, o)
		case observe.KindConstant:
			// Python keeps unreadable constants too: a second definition of a
			// name means an environment setting of that name is not certain.
			if o.Value != "" || o.Env != nil || langpkg.ResolveFacts(lang).KeepUnreadableConsts {
				name := o.Symbol // the Python reader already prefixes a class constant with its class
				if o.Class != "" && strings.HasPrefix(name, o.Class+".") {
					name = name[len(o.Class)+1:]
				}
				fs.Consts = append(fs.Consts, Const{Lang: lang, File: file, Line: o.Line, Class: o.Class, Name: name, Value: o.Value, Env: o.Env, Local: o.Function != ""})
			}
		}
	}
	for _, o := range obs {
		if o.Kind != observe.KindDefinition {
			continue
		}
		d := &Def{
			Lang: lang, File: file, Line: o.Line, Col: o.Col, Name: o.Symbol, Class: o.Class,
			Method: o.Value == "method", Static: o.Value == "static", Function: o.Function,
			Assigned: assigned[fkey{o.Function, o.Class}],
		}
		for _, a := range o.Args {
			d.Params = append(d.Params, a.Value)
		}
		if sinks != nil {
			k := fkey{o.Function, o.Class}
			for _, ci := range calls[k] {
				c := obs[ci]
				if c.Line < o.Line {
					continue
				}
				// Wrapper composition can only carry an unchanged parameter
				// through a call. Retaining every call in a large repository
				// keeps millions of observations alive without adding an edge.
				if passesParameter(c, d.Params, assigned[k]) {
					d.Calls = append(d.Calls, c)
				}
				reads := sinks.Reads(lang, c.Symbol, wild...)
				var flows []Flow
				seenArg := map[int]bool{}
				for _, rd := range reads {
					ai, ok := pickArg(c.Args, rd.Name, rd.Arg)
					if !ok || seenArg[ai] {
						continue
					}
					a := c.Args[ai]
					if a.Kind != observe.ArgIdentifier || a.Resolved != "" {
						continue
					}
					pi := paramIndex(d.Params, a.Value)
					if pi < 0 || assigned[k][a.Value] {
						continue // not a parameter, or rebound inside the function
					}
					seenArg[ai] = true
					flows = append(flows, Flow{ArgIdx: ai, ParamIdx: pi})
				}
				if len(flows) > 0 {
					d.Sinks = append(d.Sinks, SinkCall{Obs: c, Flows: flows, Hops: 1,
						Trace: []trace.Step{{File: c.File, Line: c.Line, Kind: "crypto-call", Symbol: c.Symbol}}})
				}
			}
		}
		fs.Defs = append(fs.Defs, d)
	}
	return fs
}

func passesParameter(call observe.Observation, params []string, assigned map[string]bool) bool {
	for _, arg := range call.Args {
		if arg.Kind == observe.ArgIdentifier && arg.Resolved == "" &&
			paramIndex(params, arg.Value) >= 0 && !assigned[arg.Value] {
			return true
		}
	}
	return false
}

// paramIndex finds a plain parameter by name; starred and variadic parameters
// never match (a call cannot be mapped onto them).
func paramIndex(params []string, name string) int {
	for i, p := range params {
		if p == name && !strings.HasPrefix(p, "*") && !strings.HasPrefix(p, "...") {
			return i
		}
	}
	return -1
}
