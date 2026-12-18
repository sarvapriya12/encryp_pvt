package scan

import (
	"fmt"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
)

// groupAcc collects the findings of the observations of one group: the
// alternatives of a single use that the weakness package produced (several
// values found for one config key, several wrappers sharing one name).
type groupAcc struct {
	members []groupMember
}

// groupMember is one alternative: its description (the observation's Via) and
// the range of findings it produced.
type groupMember struct {
	via    string
	lo, hi int
}

// sigOf identifies the answer of a finding, independent of where and why.
func sigOf(f finding.Finding) string {
	var c []string
	for _, x := range f.Candidates {
		c = append(c, fmt.Sprintf("%s/%s/%d/%s/%s", x.Algorithm, x.Mode, x.KeyBits, x.Curve, x.Hash))
	}
	sort.Strings(c)
	return fmt.Sprintf("%s|%s|%d|%s|%s|%s|%s|%s|%s", f.Algorithm, f.Mode, f.KeyBits, f.Curve, f.Hash, f.Padding, f.Role, f.Status, strings.Join(c, ","))
}

// mergeGroups replaces the findings of each group by one: the single answer
// when every alternative agrees, an ambiguous finding listing the candidates
// when the alternatives resolve to different answers, an unknown finding when
// they cannot be reduced to at least two known answers. The result keeps the
// order of the findings, with a group's finding at the place of its first.
func mergeGroups(fs []finding.Finding, groups []*groupAcc) []finding.Finding {
	if len(groups) == 0 {
		return fs
	}
	drop := make([]bool, len(fs))
	replace := map[int][]finding.Finding{}
	for _, g := range groups {
		var members []groupMember
		for _, m := range g.members {
			if m.hi > m.lo {
				members = append(members, m)
			}
		}
		if len(members) == 0 {
			continue
		}
		firstAt := members[0].lo
		for _, m := range members {
			for i := m.lo; i < m.hi; i++ {
				drop[i] = true
			}
		}
		replace[firstAt] = mergeOne(fs, members)
	}
	out := make([]finding.Finding, 0, len(fs))
	for i, f := range fs {
		if r, ok := replace[i]; ok {
			out = append(out, r...)
		}
		if !drop[i] {
			out = append(out, f)
		}
	}
	return out
}

func memberSig(fs []finding.Finding, m groupMember) string {
	var parts []string
	for i := m.lo; i < m.hi; i++ {
		parts = append(parts, sigOf(fs[i]))
	}
	return strings.Join(parts, "\n")
}

func mergeOne(fs []finding.Finding, members []groupMember) []finding.Finding {
	same := true
	sig0 := memberSig(fs, members[0])
	for _, m := range members[1:] {
		if memberSig(fs, m) != sig0 {
			same = false
		}
	}
	first := fs[members[0].lo]
	if same {
		var out []finding.Finding
		for i := members[0].lo; i < members[0].hi; i++ {
			f := fs[i]
			if len(members) > 1 {
				f.Detail = joinNonEmpty(f.Detail, fmt.Sprintf("the other %d alternative(s) give the same answer", len(members)-1))
			}
			out = append(out, f)
		}
		if len(out) == 1 && out[0].Status == finding.StatusUnknown {
			for _, m := range members[1:] {
				for i := m.lo; i < m.hi; i++ {
					out[0].UnknownNames = append(out[0].UnknownNames, fs[i].UnknownNames...)
				}
			}
		}
		return out
	}
	var descs []string
	var cands []finding.Candidate
	seen := map[string]bool{}
	reducible := true
	for _, m := range members {
		descs = append(descs, "("+m.via+")")
		if m.hi-m.lo != 1 {
			reducible = false
			continue
		}
		f := fs[m.lo]
		switch f.Status {
		case finding.StatusResolved:
			c := finding.Candidate{Algorithm: f.Algorithm, Mode: f.Mode, KeyBits: f.KeyBits, Curve: f.Curve, Hash: f.Hash}
			k := fmt.Sprintf("%v", c)
			if !seen[k] {
				seen[k] = true
				cands = append(cands, c)
			}
		case finding.StatusAmbiguous:
			for _, c := range f.Candidates {
				k := fmt.Sprintf("%v", c)
				if !seen[k] {
					seen[k] = true
					cands = append(cands, c)
				}
			}
		default:
			reducible = false
		}
	}
	base := finding.Finding{
		Rule: first.Rule, File: first.File, Line: first.Line, Col: first.Col, Function: first.Function,
		Kind: first.Kind, Role: first.Role, Evidence: first.Evidence, Context: first.Context, Confidence: "low", Trace: first.Trace,
	}
	if reducible && len(cands) >= 2 {
		base.Status = finding.StatusAmbiguous
		base.Candidates = cands
		var sets [][]string
		for _, m := range members {
			sets = append(sets, fs[m.lo].Flags)
		}
		base.Flags = commonFlags(sets)
		base.Detail = "the use has several possible values: " + strings.Join(descs, " ")
		return []finding.Finding{base}
	}
	base.Status = finding.StatusUnknown
	base.Detail = "the use has several possible values and they do not reduce to one known answer: " + strings.Join(descs, " ")
	for _, m := range members {
		for i := m.lo; i < m.hi; i++ {
			if fs[i].Status == finding.StatusUnknown {
				base.UnknownNames = append(base.UnknownNames, fs[i].UnknownNames...)
			}
		}
	}
	return []finding.Finding{base}
}
