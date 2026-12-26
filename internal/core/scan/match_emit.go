// Turning outcomes into findings, and the final de-duplication.

package scan

import (
	"fmt"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/trace"
)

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
				if len(out.unknownNames) > 0 {
					base.UnknownNames = append([]string(nil), out.unknownNames...)
				}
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
		if name == "" || len(name) > maxMentionNameLen {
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
