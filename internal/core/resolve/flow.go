package resolve

import (
	"fmt"
	"sort"
	"strings"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/trace"
)

// Values of variables. A call argument that is a plain name is followed to the
// values the file gives it: local assignments, field assignments of the class
// and, behind one of those, the arguments the callers in the same file pass for
// a parameter, up to eight steps. Order of execution is not analysed, so every assignment that can
// reach the use counts: one distinct value resolves the argument, several give
// one candidate each (an ambiguous finding), and anything that cannot be read
// leaves the argument unresolved. A parameter that is passed straight into a
// sink is not handled here; that is the wrapper rewrite.

const (
	maxFlowDepth   = 8
	maxFlowValues  = 4
	maxFlowSources = 32
)

// flowSources are the per-file tables the value search needs.
type flowSources struct {
	byClass map[string][]observe.Observation // class \x00 name -> assignments
	byName  map[string][]observe.Observation // name -> assignments (any scope)
	defs    map[string][]observe.Observation // function \x00 class -> definitions
	calls   map[string][]observe.Observation // callee's last name -> calls
	wild    []string                         // wildcard imports
}

func newFlowSources(obs []observe.Observation) *flowSources {
	s := &flowSources{
		byClass: map[string][]observe.Observation{}, byName: map[string][]observe.Observation{},
		defs: map[string][]observe.Observation{}, calls: map[string][]observe.Observation{},
		wild: wildcards(obs),
	}
	for _, o := range obs {
		switch o.Kind {
		case observe.KindAssignment:
			k := o.Class + "\x00" + o.Symbol
			s.byClass[k] = append(s.byClass[k], o)
			s.byName[o.Symbol] = append(s.byName[o.Symbol], o)
		case observe.KindDefinition:
			k := o.Function + "\x00" + o.Class
			s.defs[k] = append(s.defs[k], o)
		case observe.KindCall:
			n := lastSegment(o.Symbol)
			s.calls[n] = append(s.calls[n], o)
		}
	}
	return s
}

type flowSearch struct {
	f      *fileCtx
	seen   map[string]bool
	vals   []string
	froms  []string
	routes [][]trace.Step
	stack  []trace.Step
}

func (s *flowSearch) add(value, from string) bool {
	for _, v := range s.vals {
		if v == value {
			return true
		}
	}
	if len(s.vals) == maxFlowValues {
		return false
	}
	s.vals = append(s.vals, value)
	s.froms = append(s.froms, from)
	var route []trace.Step
	for i := len(s.stack) - 1; i >= 0; i-- {
		route = trace.Append(route, s.stack[i])
	}
	s.routes = append(s.routes, route)
	return true
}

// plainName returns the variable an argument names: x or this.x.
func plainName(a observe.Arg) (name string, field, ok bool) {
	if a.Kind != observe.ArgIdentifier || a.Resolved != "" {
		return "", false, false
	}
	name = a.Value
	if rest, found := strings.CutPrefix(name, "this."); found {
		name, field = rest, true
	}
	if name == "" || strings.ContainsAny(name, ".:()[]- ") {
		return "", false, false
	}
	return name, field, true
}

// value adds what one expression contributes. ok is false when it cannot be
// read, which makes the whole search fail.
func (s *flowSearch) value(a observe.Arg, at observe.Observation, depth int) bool {
	s.stack = append(s.stack, trace.Step{File: at.File, Line: at.Line, Kind: string(at.Kind), Symbol: at.Symbol})
	defer func() { s.stack = s.stack[:len(s.stack)-1] }()
	switch {
	case a.Kind == observe.ArgLiteral:
		if a.LitType == observe.LitString || a.LitType == observe.LitNumber {
			return s.add(a.Value, fmt.Sprintf("line %d", at.Line))
		}
		return a.LitType == observe.LitNull // holds nothing that could be a name
	case a.Resolved != "":
		return s.add(a.Resolved, fmt.Sprintf("line %d", at.Line))
	}
	name, field, ok := plainName(a)
	return ok && depth < maxFlowDepth && s.variable(name, field, at, depth+1)
}

func isParam(def observe.Observation, name string) int {
	for i, p := range def.Args {
		if strings.TrimLeft(p.Value, "*") == name {
			return i
		}
	}
	return -1
}

func before(a, b observe.Observation) bool {
	return a.Line < b.Line || (a.Line == b.Line && a.Col < b.Col)
}

// variable adds the values the variable may hold at the observation `at`.
func (s *flowSearch) variable(name string, field bool, at observe.Observation, depth int) bool {
	key := at.Function + "\x00" + at.Class + "\x00" + name
	if s.seen[key] {
		return false // a cycle leaves this value unresolved
	}
	s.seen[key] = true
	defer delete(s.seen, key)

	src := s.f.flows
	lang := s.f.lang
	local := s.f.assigns[assignKey(at.Function, at.Class, name)]
	declared := false
	for _, a := range local {
		declared = declared || a.Value == observe.AssignDeclare
	}
	var defs []observe.Observation
	if at.Function != "" {
		defs = src.defs[at.Function+"\x00"+at.Class]
	}
	param := -1
	if !field && len(defs) > 0 {
		param = isParam(defs[0], name)
	}

	var from []observe.Observation
	switch {
	case param >= 0:
		// a parameter used directly belongs to the wrapper rewrite; one that
		// is also reassigned is not decided here
		if depth == 0 || len(local) > 0 || len(defs) != 1 {
			return false
		}
		return s.callers(defs[0], param, depth)
	case !field && (declared || (lang != "java" && len(local) > 0)):
		for _, a := range local {
			if before(a, at) {
				from = append(from, a)
			}
		}
	case lang == "java":
		// a field: its initialiser and every method of the class that sets it
		for _, a := range src.byClass[at.Class+"\x00"+name] {
			switch {
			case a.Value == observe.AssignField, a.Value == observe.AssignThis:
				from = append(from, a)
			case a.Value == "" && !s.shadows(a, name):
				from = append(from, a)
			}
		}
	case lang == "python" && !field && at.Function != "":
		// a module-level variable, only when no function ever assigns the name
		for _, a := range src.byName[name] {
			if a.Function != "" {
				return false
			}
			if a.Class == "" {
				from = append(from, a)
			}
		}
	}
	if len(from) == 0 || len(from) > maxFlowSources {
		return false
	}
	for _, a := range from {
		if len(a.Args) != 1 || !s.value(a.Args[0], a, depth) {
			return false
		}
	}
	return true
}

// shadows reports whether the assignment a sets a local or a parameter of its
// function rather than the field of the same name.
func (s *flowSearch) shadows(a observe.Observation, name string) bool {
	for _, l := range s.f.assigns[assignKey(a.Function, a.Class, name)] {
		if l.Value == observe.AssignDeclare {
			return true
		}
	}
	for _, d := range s.f.flows.defs[a.Function+"\x00"+a.Class] {
		if isParam(d, name) >= 0 {
			return true
		}
	}
	return false
}

// callers adds what the callers in this file pass for parameter pi of def.
func (s *flowSearch) callers(def observe.Observation, pi, depth int) bool {
	d := &Def{Lang: s.f.lang, Class: def.Class, Method: def.Value == "method"}
	for _, p := range def.Args {
		d.Params = append(d.Params, strings.TrimLeft(p.Value, "*"))
	}
	sites := s.f.flows.calls[def.Function]
	if len(sites) == 0 || len(sites) > maxFlowSources {
		return false
	}
	for _, c := range sites {
		a, _, ok := callArg(c, d, pi)
		if !ok || !s.value(a, c, depth) {
			return false
		}
	}
	return true
}

// flow returns the observation with the values of its variable arguments filled
// in. With several possible values for one argument it returns one observation
// per value and the group name that ties them together.
func (f *fileCtx) flow(o observe.Observation) ([]observe.Observation, string) {
	if f.lang != "java" && f.lang != "python" && f.lang != "go" && f.lang != "javascript" && f.lang != "typescript" &&
		f.lang != "c" && f.lang != "cpp" && f.lang != "csharp" && f.lang != "rust" && f.lang != "php" && f.lang != "ruby" {
		return []observe.Observation{o}, ""
	}
	set := func(base observe.Observation, i int, value, from, name string, route []trace.Step) observe.Observation {
		args := append([]observe.Arg(nil), base.Args...)
		args[i].Resolved = value
		args[i].Provenance = fmt.Sprintf("variable %s set at %s %s", name, f.file, from)
		base.Args = args
		base.Trace = trace.Append(base.Trace, route...)
		base.MaxConfidence = capConf(base.MaxConfidence, "medium") // order of execution is not analysed
		return base
	}
	many, manyName := -1, ""
	var manyVals, manyFroms []string
	var manyRoutes [][]trace.Step
	for i, a := range o.Args {
		name, field, ok := plainName(a)
		if !ok {
			continue
		}
		s := &flowSearch{f: f, seen: map[string]bool{}}
		if !s.variable(name, field, o, 0) || len(s.vals) == 0 {
			continue
		}
		if len(s.vals) == 1 {
			o = set(o, i, s.vals[0], s.froms[0], name, s.routes[0])
			continue
		}
		if many < 0 {
			many, manyName, manyVals, manyFroms, manyRoutes = i, name, s.vals, s.froms, s.routes
		}
	}
	if many < 0 {
		return []observe.Observation{o}, ""
	}
	order := make([]int, len(manyVals))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool { return manyVals[order[a]] < manyVals[order[b]] })
	var out []observe.Observation
	for _, k := range order {
		v := set(o, many, manyVals[k], manyFroms[k], manyName, manyRoutes[k])
		v.Via = joinVia(v.Via, fmt.Sprintf("%s = %s at %s", manyName, clipText(manyVals[k], 60), manyFroms[k]))
		out = append(out, v)
	}
	return out, fmt.Sprintf("flow:%s:%d:%d", o.File, o.Line, o.Col)
}
