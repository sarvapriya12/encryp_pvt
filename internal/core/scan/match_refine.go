// Passes over the whole file after evaluation: modes, refining calls, restated parameters.

package scan

import (
	"fmt"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
)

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
	fc.absorbReferences()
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
				fc.obs[j].Line-fc.obs[i].Line > maxRestateLineGap {
				continue
			}
			if strings.Contains(fc.obs[i].Raw, fc.obs[j].Raw) && q.comps[0].sig() == p.comps[0].sig() && q.comps[0].role == p.comps[0].role {
				fc.consumed[j] = true
				break
			}
		}
	}
}

// suppliesParam reports whether the component carries what the specification
// fills: a curve entity, or an iteration count.
func suppliesParam(spec *knowledge.ParamSpec, c comp) bool {
	switch spec.Fills {
	case knowledge.FillsCurve:
		return c.ent.Type == "curve"
	case knowledge.FillsIterations:
		return c.iterations > 0
	}
	return false
}

// absorbParamSpecs folds standalone parameter-specification constructors (the
// ParamSpec entries of the knowledge base, such as Java's PBEKeySpec) into a
// matching cryptographic operation in the same function so parameters are kept
// without emitting duplicate findings.
func (fc *fileCtx) absorbParamSpecs() {
	ix := fc.e.ix
	if len(ix.paramSpecs) == 0 {
		return
	}
	for j, p := range fc.memo {
		if p == nil || !p.matched || p.status != finding.StatusResolved || fc.consumed[j] || p.refine || len(p.comps) != 1 {
			continue
		}
		spec := ix.paramSpec(fc.obs[j].Symbol)
		if spec == nil {
			continue
		}
		pc := p.comps[0]
		var matchIdx = -1
		ambig := false
		for i, q := range fc.memo {
			if i == j || q == nil || !q.matched || q.status != finding.StatusResolved || fc.consumed[i] || q.refine || len(q.comps) != 1 {
				continue
			}
			if fc.obs[i].Function != fc.obs[j].Function || ix.paramSpec(fc.obs[i].Symbol) != nil {
				continue
			}
			qc := q.comps[0]
			if !suppliesParam(spec, pc) || !spec.Accepts(qc.ent.ID, qc.role) {
				continue
			}
			if matchIdx >= 0 {
				ambig = true
			}
			matchIdx = i
		}
		if matchIdx < 0 || ambig {
			continue
		}
		qc := &fc.memo[matchIdx].comps[0]
		if spec.Fills == knowledge.FillsCurve && qc.curve == "" {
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

// absorbReferences folds a matched reference observation into the call that
// already reports the site. A symbol written inside a reported call
// (key.Sign(r, d, crypto.SHA256), mldsa.Verify(..., &mldsa.Options{})) is an
// argument of that operation and never a second finding. A symbol that is only
// on the same line as a call is folded in when the call reports the same entity.
func (fc *fileCtx) absorbReferences() {
	for j, p := range fc.memo {
		if p == nil || !p.matched || fc.consumed[j] || fc.obs[j].Kind != observe.KindReference || len(p.comps) != 1 {
			continue
		}
		ref, r := p.comps[0].ent, fc.obs[j]
		for i, q := range fc.memo {
			c := fc.obs[i]
			if i == j || q == nil || !q.matched || fc.consumed[i] || c.Kind != observe.KindCall || c.Function != r.Function {
				continue
			}
			if c.Line > r.Line || r.Line-c.Line > maxRestateLineGap {
				continue
			}
			inside := r.Raw != "" && strings.Contains(c.Raw, r.Raw)
			if inside || (c.Line == r.Line && outcomeMentionsEntity(q, ref)) {
				fc.consumed[j] = true
				break
			}
		}
	}
}

func outcomeMentionsEntity(out *outcome, ref knowledge.Entity) bool {
	if out == nil || !out.matched {
		return false
	}
	checkComp := func(c comp) bool {
		if c.ent.ID == ref.ID || c.hash == ref.ID || c.mode == ref.ID || c.curve == ref.ID || c.padding == ref.ID {
			return true
		}
		for _, ex := range c.extra {
			if ex.ID == ref.ID {
				return true
			}
		}
		return false
	}
	for _, c := range out.comps {
		if checkComp(c) {
			return true
		}
	}
	for _, c := range out.cands {
		if checkComp(c) {
			return true
		}
	}
	return false
}
