package resolve

import (
	"fmt"
	"slices"
	"strings"

	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/trace"
)

// declaredMatches reports whether a call symbol is the declared callee: equal,
// or one is a dotted tail of the other (a declaration may give the module path
// the call omits, or the reverse).
func declaredMatches(decl, sym string) bool {
	return sym == decl || strings.HasSuffix(sym, "."+decl) || strings.HasSuffix(decl, "."+sym)
}

// wrapperCall rewrites a call to a wrapper into the sink calls it stands for.
// It returns false when the call is not a call to a wrapper; a call that
// cannot be decided (a name several definitions share) is left as it is and a
// note is recorded.
func (f *fileCtx) wrapperCall(o observe.Observation) ([]observe.Observation, bool) {
	r := f.r
	var out []observe.Observation
	for _, d := range r.opts.Declared {
		if d.Lang == f.lang && declaredMatches(d.Call, o.Symbol) {
			out = append(out, f.synthDeclared(o, d))
		}
	}
	if len(out) > 0 {
		r.nCalls.Add(1)
		return out, true
	}
	var cands []*Def
	for _, d := range r.match(f.lang, f.file, o.Symbol, o.Class) {
		if r.selfCall(d, f.lang, f.file, o.Function, o.Class, o.Line) {
			continue
		}
		cands = append(cands, d)
	}
	if langpkg.ResolveFacts(f.lang).Overloads {
		cands = overloadsByArity(cands, len(o.Args))
	}
	var wrappers []*Def
	for _, d := range cands {
		if d.IsWrapper() || d.Exhausted {
			wrappers = append(wrappers, d)
		}
	}
	if len(wrappers) == 0 {
		return nil, false
	}
	for _, d := range wrappers {
		if d.Exhausted {
			f.notes = append(f.notes, Note{File: o.File, Line: o.Line, Col: o.Col, Function: o.Function,
				Rule: RuleWrapperDepth, Detail: fmt.Sprintf("the call %s reaches %s, but a wrapper chain exceeds %d call hops or the summary limit; algorithm unknown for the unresolved tail", o.Symbol, d.label(), r.opts.Limits.WrapperHops)})
		}
	}
	if len(cands) > 1 {
		r.nAmbig.Add(1)
		simple := len(wrappers) == len(cands)
		for _, d := range wrappers {
			if len(d.Sinks) != 1 {
				simple = false
			}
		}
		var names []string
		for _, d := range cands {
			kind := "not a wrapper"
			if d.IsWrapper() {
				kind = "a wrapper"
			}
			names = append(names, d.label()+" ("+kind+")")
		}
		if !simple {
			f.notes = append(f.notes, Note{
				File: o.File, Line: o.Line, Col: o.Col, Function: o.Function, Rule: RuleAmbiguousCallee,
				Detail: fmt.Sprintf("the call %s may reach a wrapper of a sink, but the name belongs to several definitions: %s; not guessed",
					o.Symbol, strings.Join(names, ", ")),
			})
			return nil, false
		}
		group := fmt.Sprintf("wrap:%s:%d:%d", o.File, o.Line, o.Col)
		for _, d := range wrappers {
			s := f.synth(o, d, d.Sinks[0])
			s.Group = group
			out = append(out, s)
		}
		r.nCalls.Add(1)
		return out, true
	}
	d := wrappers[0]
	for _, sc := range d.Sinks {
		out = append(out, f.synth(o, d, sc))
	}
	r.nCalls.Add(1)
	return out, true
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// callArg finds the argument of the call o that feeds parameter p of the
// wrapper definition d. ok is false when it cannot be told (a starred
// argument in front, a parameter the call does not pass).
func callArg(o observe.Observation, d *Def, pi int) (observe.Arg, string, bool) {
	name := d.Params[pi]
	for _, a := range o.Args {
		if a.Name == name {
			return a, "", true
		}
	}
	shift := 0
	if df := langpkg.ResolveFacts(d.Lang); df.SelfParam && d.Method && len(d.Params) > 0 && slices.Contains(df.SelfReceivers, d.Params[0]) {
		shift = 1
		// Class.method(obj, ...) passes the receiver explicitly
		if i := strings.LastIndexByte(o.Symbol, '.'); i > 0 && d.Class != "" && lastSegment(o.Symbol[:i]) == lastSegment(d.Class) {
			shift = 0
		}
	}
	idx := pi - shift
	if idx < 0 {
		return observe.Arg{}, "the parameter is the receiver", false
	}
	pos := 0
	for _, a := range o.Args {
		if a.Name != "" {
			continue
		}
		if strings.HasPrefix(a.Value, "*") && a.Kind != observe.ArgLiteral {
			return observe.Arg{}, "a starred argument comes before it", false
		}
		if pos == idx {
			return a, "", true
		}
		pos++
	}
	return observe.Arg{}, "the call does not pass it (the definition's default is not followed)", false
}

// synth builds the sink call that the call o of wrapper d stands for.
func (f *fileCtx) synth(o observe.Observation, d *Def, sc SinkCall) observe.Observation {
	s := sc.Obs
	s.File, s.Line, s.Col, s.Function, s.Class, s.Raw = o.File, o.Line, o.Col, o.Function, o.Class, o.Raw
	s.Args = append([]observe.Arg(nil), sc.Obs.Args...)
	s.Trace = trace.Append(o.Trace, trace.Step{File: o.File, Line: o.Line, Kind: "wrapper-call", Symbol: o.Symbol})
	s.Trace = trace.Append(s.Trace, sc.Trace...)
	var notes []string
	for _, fl := range sc.Flows {
		sinkArg := s.Args[fl.ArgIdx]
		a, why, ok := callArg(o, d, fl.ParamIdx)
		if !ok {
			s.Args[fl.ArgIdx] = observe.Arg{Kind: observe.ArgUnknown, Value: d.Params[fl.ParamIdx], Name: sinkArg.Name}
			notes = append(notes, fmt.Sprintf("parameter %q is not mapped onto the call: %s", d.Params[fl.ParamIdx], why))
			continue
		}
		a.Name = sinkArg.Name
		s.Args[fl.ArgIdx] = a
	}
	s.MaxConfidence = capConf(s.MaxConfidence, "medium") // derived through a name match, not read at the call
	s.Via = fmt.Sprintf("through wrapper %s, which passes its parameter to %s", d.label(), sc.Obs.Symbol)
	if len(notes) > 0 {
		s.Via += "; " + strings.Join(notes, "; ")
	}
	return s
}

// synthDeclared builds the sink call a declared wrapper stands for.
func (f *fileCtx) synthDeclared(o observe.Observation, d DeclaredWrapper) observe.Observation {
	s := observe.Observation{
		Kind: observe.KindCall, Lang: o.Lang, File: o.File, Line: o.Line, Col: o.Col,
		Function: o.Function, Class: o.Class, Symbol: d.Sink, Raw: o.Raw,
	}
	var pos []observe.Arg
	for _, a := range o.Args {
		if a.Name == "" {
			pos = append(pos, a)
		}
	}
	for _, ci := range d.Args {
		switch {
		case ci < 0:
			s.Args = append(s.Args, observe.Arg{Kind: observe.ArgUnknown, Value: "(not passed)"})
		case ci < len(pos):
			s.Args = append(s.Args, pos[ci])
		default:
			s.Args = append(s.Args, observe.Arg{Kind: observe.ArgUnknown, Value: fmt.Sprintf("(argument %d is not passed)", ci)})
		}
	}
	s.MaxConfidence = "medium"
	s.Trace = trace.Append(o.Trace, trace.Step{File: o.File, Line: o.Line, Kind: "wrapper-call", Symbol: o.Symbol},
		trace.Step{File: o.File, Line: o.Line, Kind: "declared-sink", Symbol: d.Sink})
	s.Via = fmt.Sprintf("through the wrapper %s declared in %s, which passes its arguments to %s", d.Call, d.Source, d.Sink)
	return s
}

// capConf returns the weaker of two confidence caps ("" means no cap).
func capConf(cur, limit string) string {
	rank := map[string]int{"": 3, "high": 2, "medium": 1, "low": 0}
	if rank[limit] < rank[cur] {
		return limit
	}
	return cur
}

// selfCall reports a call from inside the definition itself. In Java sibling
// overloads share the name, so the definition around the call is the last one
// of that name that starts at or before it.
func (r *Repo) selfCall(d *Def, lang, file, function, class string, line int) bool {
	if d.File != file || d.Function != function || d.Class != class {
		return false
	}
	if !langpkg.ResolveFacts(lang).Overloads {
		return true
	}
	if d.Line > line {
		return false
	}
	for _, other := range r.defsByFile[file] {
		if other.Function == function && other.Class == class && other.Line > d.Line && other.Line <= line {
			return false
		}
	}
	return true
}

// overloadsByArity drops the overloads of one class that cannot take this many
// arguments. Java prefers an exact count over varargs, so an exact match rules
// out the others. Candidates from different classes are left as they are.
func overloadsByArity(cands []*Def, args int) []*Def {
	var exact []*Def
	for _, d := range cands {
		if d.File != cands[0].File || d.Class != cands[0].Class {
			return cands
		}
		if len(d.Params) == args {
			exact = append(exact, d)
		}
	}
	if len(exact) == 0 {
		return cands
	}
	return exact
}
