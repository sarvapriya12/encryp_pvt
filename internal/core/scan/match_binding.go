// Applying one binding to a call: the entity, the facts it states, and its parameters.

package scan

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
)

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
	fc.applyTypeArg(comps, ti, b, o.Symbol)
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
						out.unknownNames = append(out.unknownNames, name)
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
		var why, rawName string
		res, why, rawName = fc.entityFromScoped(i, ref.Parse, ref.Scope, v)
		if res == nil {
			why = fmt.Sprintf("%s of %s: %s", argLabel(ref.Name, ref.Arg), o.Symbol, why)
			fam, known := ix.kb.Entity(ref.Fallback)
			if !known {
				uo := unknownOutcome(b, o, why)
				if rawName != "" {
					uo.unknownNames = []string{rawName}
				}
				return nil, nil, uo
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

// applyTypeArg adds what the first type argument of the call states, when the
// binding reads it and the knowledge base names it (see KB.TypeArgFact).
func (fc *fileCtx) applyTypeArg(comps []comp, ti int, b knowledge.Binding, symbol string) {
	if b.TypeArg == "" {
		return
	}
	e, bits := fc.e.ix.kb.TypeArgFact(b.TypeArg, knowledge.FirstTypeArg(symbol))
	t := &comps[ti]
	if e.ID != "" && t.hash == "" {
		t.hash = e.ID
		t.extra = append(t.extra, e)
	}
	if bits > 0 && t.keyBits == 0 {
		t.keyBits = bits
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
	if pr.Entity != "" && c.ent.ID != pr.Entity {
		return
	}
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
		r, why, _ := fc.entityFrom(i, parse, v)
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
