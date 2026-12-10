package scan

import (
	"encrypinv/internal/core/constructs"
	"encrypinv/internal/core/finding"
)

// handWritten turns the fingerprints found in a file into findings. The flags
// and the primitive come from the entity, as for a library call.
func (ix *Index) handWritten(hits []constructs.Hit, file, ctxTag string) []finding.Finding {
	var out []finding.Finding
	for _, h := range hits {
		role := h.Rule.Role
		var f finding.Finding
		if h.Rule.Entity != "" {
			e, ok := ix.kb.Entity(h.Rule.Entity)
			if !ok {
				continue
			}
			f = ix.toFinding(ix.expand(e, role)[0])
		} else {
			f = finding.Finding{Status: finding.StatusAmbiguous, Role: role}
			for _, id := range h.Rule.Candidates {
				f.Candidates = append(f.Candidates, finding.Candidate{Algorithm: id, Reason: "shares this fingerprint"})
			}
		}
		f.Rule, f.File, f.Line, f.Col, f.Function = h.Rule.ID, file, h.Line, h.Col, h.Function
		f.Evidence, f.Context = h.Evidence, contextOf(ctxTag)
		f.Confidence = "medium"
		if h.Evidence == "mentioned" {
			f.Confidence = "low"
		}
		f.Detail = "possible hand-written implementation: " + h.Rule.Detail
		out = append(out, f)
	}
	return out
}
