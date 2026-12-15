package resolve

import (
	"fmt"
	"sort"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/trace"
)

// expandWrappers composes direct parameter-to-sink summaries. Each round
// reads a snapshot of the preceding round, so cycles terminate and the hop
// limit cannot be crossed by iteration order.
func (r *Repo) expandWrappers() {
	var defs []*Def
	for _, group := range r.defsByName {
		defs = append(defs, group...)
	}
	sort.Slice(defs, func(i, j int) bool {
		if defs[i].File != defs[j].File {
			return defs[i].File < defs[j].File
		}
		if defs[i].Line != defs[j].Line {
			return defs[i].Line < defs[j].Line
		}
		if defs[i].Col != defs[j].Col {
			return defs[i].Col < defs[j].Col
		}
		return defs[i].Name < defs[j].Name
	})
	type edge struct {
		call   observe.Observation
		target *Def
	}
	edges := map[*Def][]edge{}
	for _, d := range defs {
		for _, c := range d.Calls {
			targets := r.match(d.Lang, d.File, c.Symbol, c.Class)
			if len(targets) == 1 && targets[0] != d {
				edges[d] = append(edges[d], edge{c, targets[0]})
			}
		}
	}
	for round := 2; round <= r.opts.Limits.WrapperHops; round++ {
		snapshot := map[*Def][]SinkCall{}
		for _, d := range defs {
			snapshot[d] = append([]SinkCall(nil), d.Sinks...)
		}
		changed := false
		for _, d := range defs {
			seen := map[string]bool{}
			for _, sc := range d.Sinks {
				seen[sinkSignature(sc)] = true
			}
			for _, e := range edges[d] {
				c, target := e.call, e.target
				var composed []SinkCall
				hasFlow := false
				for _, inner := range snapshot[target] {
					if inner.Hops >= r.opts.Limits.WrapperHops {
						d.Exhausted = true
						continue
					}
					sc := composeSink(d, c, target, inner)
					if len(sc.Flows) > 0 {
						hasFlow = true
					}
					composed = append(composed, sc)
				}
				if !hasFlow {
					continue
				}
				// Never mark a call folded unless every sink it stands for is kept.
				var toAdd []SinkCall
				for _, sc := range composed {
					sig := sinkSignature(sc)
					if seen[sig] {
						continue
					}
					seen[sig] = true
					toAdd = append(toAdd, sc)
				}
				if len(d.Sinks)+len(toAdd) > maxWrapperSinks {
					d.Exhausted = true
					break
				}
				if d.ComposedCalls == nil {
					d.ComposedCalls = map[[2]int]bool{}
				}
				d.ComposedCalls[[2]int{c.Line, c.Col}] = true
				if len(toAdd) > 0 {
					d.Sinks = append(d.Sinks, toAdd...)
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	// Surface an unresolved tail at every caller of a depth-limited wrapper.
	for round := 0; round < r.opts.Limits.WrapperHops; round++ {
		changed := false
		for _, d := range defs {
			if d.Exhausted {
				continue
			}
			for _, e := range edges[d] {
				target := e.target
				if target.Exhausted {
					d.Exhausted, changed = true, true
					break
				}
				for _, sc := range target.Sinks {
					if sc.Hops >= r.opts.Limits.WrapperHops {
						d.Exhausted, changed = true, true
						break
					}
				}
				if d.Exhausted {
					break
				}
			}
		}
		if !changed {
			break
		}
	}
}

func sinkSignature(sc SinkCall) string {
	o := sc.Obs
	return fmt.Sprintf("%s:%d:%d:%s:%v:%v", o.File, o.Line, o.Col, o.Symbol, o.Args, sc.Flows)
}

func composeSink(outer *Def, call observe.Observation, innerDef *Def, inner SinkCall) SinkCall {
	sc := SinkCall{Obs: inner.Obs, Hops: inner.Hops + 1}
	sc.Trace = trace.Append([]trace.Step{{File: call.File, Line: call.Line, Kind: "wrapper-call", Symbol: call.Symbol}}, inner.Trace...)
	sc.Obs.Args = append([]observe.Arg(nil), inner.Obs.Args...)
	for _, flow := range inner.Flows {
		if flow.ArgIdx >= len(sc.Obs.Args) || flow.ParamIdx >= len(innerDef.Params) {
			continue
		}
		a, _, ok := callArg(call, innerDef, flow.ParamIdx)
		if !ok {
			sc.Obs.Args[flow.ArgIdx] = observe.Arg{Kind: observe.ArgUnknown, Value: "unmapped wrapper argument"}
			continue
		}
		if a.Kind == observe.ArgIdentifier && a.Resolved == "" {
			if pi := paramIndex(outer.Params, a.Value); pi >= 0 && !outer.Assigned[a.Value] {
				sc.Flows = append(sc.Flows, Flow{ArgIdx: flow.ArgIdx, ParamIdx: pi})
				continue
			}
		}
		if a.Kind == observe.ArgLiteral || a.Resolved != "" {
			a.Name = sc.Obs.Args[flow.ArgIdx].Name
			sc.Obs.Args[flow.ArgIdx] = a
		} else {
			sc.Obs.Args[flow.ArgIdx] = observe.Arg{Kind: observe.ArgUnknown, Value: "unresolved wrapper argument"}
		}
	}
	return sc
}
