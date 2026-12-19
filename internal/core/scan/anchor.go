package scan

import (
	"fmt"
	"slices"

	"encrypinv/internal/core/finding"
)

// anchorUnreadSinks reports a wrapped call once, where it is. A helper such as
// sign(String alg) { Signature.getInstance(alg); } yields one finding per call
// site. When a call site passes a value that can be read, those findings are
// the answer and nothing changes. When none does, they are copies of the same
// unknown, so they become one finding at the crypto call itself, which names
// the call sites.
func anchorUnreadSinks(all []finding.Finding) []finding.Finding {
	type site struct {
		rule, file string
		line       int
	}
	members := map[site][]int{}
	readable := map[site]bool{}
	for i, f := range all {
		n := len(f.Trace)
		if n < 2 || f.Trace[n-1].Kind != "crypto-call" {
			continue
		}
		wrapped := false
		for _, step := range f.Trace {
			if step.Kind == "wrapper-call" {
				wrapped = true
				break
			}
		}
		if !wrapped {
			continue
		}
		s := site{f.Rule, f.Trace[n-1].File, f.Trace[n-1].Line}
		members[s] = append(members[s], i)
		if f.Status != finding.StatusUnknown {
			readable[s] = true
		}
	}
	drop := map[int]bool{}
	for s, idx := range members {
		if readable[s] {
			continue
		}
		slices.SortFunc(idx, func(a, b int) int {
			if all[a].File != all[b].File {
				if all[a].File < all[b].File {
					return -1
				}
				return 1
			}
			return all[a].Line - all[b].Line
		})
		keep := idx[0]
		var sites []string
		for _, i := range idx {
			if at := fmt.Sprintf("%s:%d", all[i].File, all[i].Line); !slices.Contains(sites, at) {
				sites = append(sites, at)
			}
			if all[i].File == s.file {
				keep = i // same file as the call: its context is the right one
			}
		}
		var collectedNames []string
		for _, i := range idx {
			collectedNames = append(collectedNames, all[i].UnknownNames...)
			if i != keep {
				drop[i] = true
			}
		}
		f := &all[keep]
		f.UnknownNames = collectedNames
		f.File, f.Line, f.Col, f.Function = s.file, s.line, 0, ""
		shown := sites
		more := ""
		if len(shown) > 5 {
			more = fmt.Sprintf(" and %d more", len(shown)-5)
			shown = shown[:5]
		}
		f.Detail = fmt.Sprintf("the algorithm is passed in by the caller, and no call site passes a value that can be read (%d call site(s): %s%s)",
			len(sites), joinComma(shown), more)
	}
	if len(drop) == 0 {
		return all
	}
	out := make([]finding.Finding, 0, len(all)-len(drop))
	for i, f := range all {
		if !drop[i] {
			out = append(out, f)
		}
	}
	return out
}

func joinComma(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}
