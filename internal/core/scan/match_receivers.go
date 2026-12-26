// Receiver and constructor tracking: which type a variable holds, so a method call on it finds its binding.

package scan

import (
	"sort"
	"strings"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
)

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
