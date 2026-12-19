package scan

import (
	"encrypinv/internal/core/constructs"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
)

// handWritten sends decoded construction hits through the same claim
// assembler used for parsed key and keystore assets.
func (ix *Index) handWritten(hits []constructs.Hit, file, ctxTag string) []finding.Finding {
	fc := &fileCtx{e: &Engine{ix: ix}}
	var out []finding.Finding
	for _, h := range hits {
		if h.Rule.Entity != "" {
			if _, ok := ix.kb.Entity(h.Rule.Entity); !ok {
				continue
			}
		}
		cl := assetClaim{
			at:   observe.Observation{File: file, Line: h.Line, Col: h.Col, Function: h.Function},
			rule: h.Rule.ID, role: h.Rule.Role, evidence: h.Evidence, context: contextOf(ctxTag),
			confidence: "medium", detail: ix.kb.AssetDetail("construction_prefix") + h.Rule.Detail,
			lookup: "entity", identifier: h.Rule.Entity, candidates: h.Rule.Candidates, firstOnly: true,
		}
		if h.Evidence == "mentioned" {
			cl.confidence = "low"
		}
		out = append(out, fc.assembleAssetClaim(cl)...)
	}
	return out
}
