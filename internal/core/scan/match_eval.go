// Evaluation of one observation: memoised dispatch, list arguments, and merging of the outcomes.

package scan

import (
	"fmt"
	"path"
	"strings"
	"unicode"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
)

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
	case o.Kind == observe.KindImport || o.Kind == observe.KindReference:
		return "mentioned"
	case o.Kind == observe.KindConfigKey && o.Lang == "manifest":
		return "mentioned"
	case o.Lang == "config" && strings.HasPrefix(o.Symbol, observe.ConfigListPrefix):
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
	case o.Kind == observe.KindCall || o.Kind == observe.KindConfigKey || o.Kind == observe.KindReference:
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
	if o.Kind != observe.KindImport && o.Kind != observe.KindReference && o.Via == "" && langpkg.ImportFacts(o.Lang).Gated && fc.e.ix.exact(o.Lang, o.Symbol) && !covered(o.Symbol, fc.imports) {
		return &outcome{}
	}
	var outs []guardedOutcome
	for _, b := range bs {
		if b.Reference != (o.Kind == observe.KindReference) {
			continue
		}
		if b.Match == "member-name" && o.Kind != observe.KindCall {
			continue
		}
		if calls := langpkg.Get(o.Lang).Calls; calls.RequireImport && calls.BindingLang == "" && b.Match != "member-name" && b.Library != "" && !hasLibraryImport(b.Library, fc.imports) {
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
		if b.AnyArgName != "" {
			matched := false
			for _, a := range o.Args {
				if a.Name == b.AnyArgName {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		var out *outcome
		if b.EntityFrom != nil && b.EntityFrom.Rest {
			out = fc.evalList(i, o, b)
		} else {
			out = fc.evalBinding(i, o, b)
		}
		outs = append(outs, guardedOutcome{key: guardKey(b), out: out})
	}
	if len(outs) == 0 {
		return &outcome{}
	}
	return combineGuardedOutcomes(outs)
}

type guardedOutcome struct {
	key string
	out *outcome
}

func guardKey(b knowledge.Binding) string {
	switch {
	case b.AnyArgName != "":
		return "name:" + b.AnyArgName
	case b.AnyArgEquals != "":
		return "eq:" + b.AnyArgEquals
	case b.AnyArgPrefix != "":
		return "pre:" + b.AnyArgPrefix
	}
	return ""
}

// combineGuardedOutcomes emits separate findings when distinct argument guards
// matched different options on the same command, while preserving ambiguity
// merging for unguarded or competing bindings of the same call.
func combineGuardedOutcomes(items []guardedOutcome) *outcome {
	if len(items) == 1 {
		return items[0].out
	}
	all := make([]*outcome, len(items))
	allGuarded := true
	var order []string
	byKey := map[string][]*outcome{}
	for idx, it := range items {
		all[idx] = it.out
		if it.key == "" {
			allGuarded = false
		}
		if _, ok := byKey[it.key]; !ok {
			order = append(order, it.key)
		}
		byKey[it.key] = append(byKey[it.key], it.out)
	}
	if !allGuarded || len(order) == 1 {
		return mergeOutcomes(all)
	}
	var flat []*outcome
	for _, k := range order {
		g := byKey[k]
		merged := g[0]
		if len(g) > 1 {
			merged = mergeOutcomes(g)
		}
		more := merged.more
		merged.more = nil
		flat = append(flat, merged)
		for _, m := range more {
			m.more = nil
			flat = append(flat, m)
		}
	}
	head := flat[0]
	head.more = flat[1:]
	return head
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
	var elems []observe.Arg
	if ref.Name != "" {
		a, ok := pickArg(args, ref.Name, ref.Arg)
		if !ok {
			return unknownOutcome(b, o, fmt.Sprintf("%s is not present in the call to %s", argLabel(ref.Name, ref.Arg), o.Symbol))
		}
		elems = splitOptionListArg(a)
	} else {
		for k := ref.Arg; k >= 0 && k < len(args); k++ {
			if args[k].Name != "" {
				continue
			}
			elems = append(elems, args[k])
		}
	}
	var outs []*outcome
	var unread, unreadNames []string
	enabled := 0
	for _, a := range elems {
		if hasAnyPrefix(a.Value, ref.DropPrefixes) {
			continue
		}
		for _, p := range ref.TrimPrefixes {
			a.Value = strings.TrimPrefix(a.Value, p)
		}
		enabled++
		one := o
		one.Kind, one.Args = observe.KindCall, []observe.Arg{a}
		bb, r := b, ref
		r.Arg, r.Name, r.Rest = 0, "", false
		bb.EntityFrom = &r
		out := fc.evalBinding(i, one, bb)
		out.evidence = evidenceOf(o)
		if out.status == finding.StatusUnknown {
			unread = append(unread, clip(a.Value, "?"))
			unreadNames = append(unreadNames, out.unknownNames...)
			continue
		}
		outs = append(outs, out)
	}
	if len(unread) > 0 {
		uo := unknownOutcome(b, o, fmt.Sprintf("%d list entries not recognised", len(unread)))
		uo.unknownNames = unreadNames
		outs = append(outs, uo)
	}
	if len(outs) == 0 {
		if enabled == 0 && len(elems) > 0 {
			return &outcome{} // every entry disables something
		}
		return unknownOutcome(b, o, "the list could not be read")
	}
	head := outs[0]
	head.more = outs[1:]
	return head
}

func splitOptionListArg(a observe.Arg) []observe.Arg {
	var raw string
	switch {
	case a.Kind == observe.ArgLiteral && a.LitType == observe.LitString:
		raw = a.Value
	case a.Resolved != "":
		raw = a.Resolved
	default:
		return []observe.Arg{a}
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || r == ',' })
	out := make([]observe.Arg, 0, len(parts))
	for _, p := range parts {
		out = append(out, observe.Arg{
			Kind:       observe.ArgLiteral,
			LitType:    observe.LitString,
			Value:      p,
			Provenance: a.Provenance,
			Line:       a.Line,
		})
	}
	return out
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// hasLibraryImport checks whether any import observation in the file covers the
// binding's library name (exact, separator-normalised, or package-subpath prefix).
func hasLibraryImport(lib string, imports []observe.Observation) bool {
	norm := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "::", ".")) }
	wantRaw := strings.ToLower(lib)
	wantNorm := norm(lib)
	for _, imp := range imports {
		gotRaw := strings.ToLower(imp.Symbol)
		gotNorm := norm(imp.Symbol)
		if gotRaw == wantRaw || gotNorm == wantNorm ||
			strings.HasPrefix(gotRaw, wantRaw+"/") || strings.HasPrefix(gotNorm, wantNorm+".") {
			return true
		}
	}
	return false
}
