package scan

import (
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
)

// assetClaim is the scanner's typed interpretation of a decoded asset or
// construction fingerprint. It contains identifiers and metadata, never the
// underlying key, password, or source bytes.
type assetClaim struct {
	at           observe.Observation
	rule         string
	unknownRule  string
	role         string
	evidence     string
	confidence   string
	context      string
	detail       string
	unknown      string
	lookup       string // empty, name, key, oid, pem-dek, or entity
	identifier   string
	candidates   []string
	keyBits      int
	iterations   int
	curve        string
	signatureOID string
	hashOID      string
	allParts     bool
	primaryOnly  bool
	firstOnly    bool
	crlParts     bool
	entityBits   bool
	partDetail   bool
	roleFromType bool
	omitName     bool // the identifier is not an algorithm-position name
}

// assembleAssetClaim is the one path that turns an asset claim into findings.
// Selection is by whole name, OID, or a validated construction rule entity;
// failed selection always produces an unknown finding.
func (fc *fileCtx) assembleAssetClaim(cl assetClaim) []finding.Finding {
	base := finding.Finding{
		Rule: cl.rule, File: cl.at.File, Line: cl.at.Line, Col: cl.at.Col,
		Function: cl.at.Function, Role: cl.role, Evidence: cl.evidence,
		Confidence: cl.confidence, Context: cl.context, Detail: cl.detail,
	}
	if cl.lookup == "" {
		base.Status = finding.StatusUnknown
		return []finding.Finding{base}
	}
	if len(cl.candidates) > 0 {
		base.Status = finding.StatusAmbiguous
		for _, id := range cl.candidates {
			base.Candidates = append(base.Candidates, finding.Candidate{Algorithm: id, Reason: "shares this fingerprint"})
		}
		return []finding.Finding{base}
	}
	var comps []comp
	if cl.lookup == "pem-dek" {
		res, ok := fc.parseComposite("pem-dek", cl.identifier)
		if ok {
			comps = fc.e.ix.expand(res.ent, cl.role)
			applyEntityFacts(comps, primaryIndex(comps), res)
		}
	} else {
		kb := fc.e.ix.kb
		var ent knowledge.Entity
		var ok bool
		switch cl.lookup {
		case "key":
			ent, ok = kb.Resolve(cl.identifier)
			if !ok {
				ent, ok = kb.ResolveIn("ssh", cl.identifier)
			}
			if !ok {
				ent, ok = kb.ResolveOID(cl.identifier)
			}
		case "name":
			ent, ok = kb.Resolve(cl.identifier)
		case "oid":
			ent, ok = kb.ResolveOID(cl.identifier)
		case "entity":
			ent, ok = kb.Entity(cl.identifier)
		}
		if ok {
			role := cl.role
			if cl.roleFromType {
				role = "encrypt"
				if ent.Type == "signature" {
					role = "sign"
				}
			}
			if cl.crlParts {
				c := fc.e.ix.single(ent, role)
				for _, part := range kb.Parts(ent.ID) {
					if pe, found := kb.Entity(part.Entity); found && pe.Type == knowledge.TypeHash {
						c.hash = pe.ID
					} else if found {
						c = fc.e.ix.single(pe, role)
					}
				}
				comps = []comp{c}
			} else if cl.allParts || cl.primaryOnly || cl.firstOnly {
				comps = fc.e.ix.expand(ent, role)
			} else {
				comps = []comp{fc.e.ix.single(ent, role)}
			}
			for i := range comps {
				c := &comps[i]
				primary := c.primary || len(comps) == 1 || (!cl.allParts && !cl.primaryOnly)
				if cl.keyBits > 0 && primary {
					c.keyBits = cl.keyBits
				}
				if cl.entityBits && primary && len(ent.KeyBits) == 1 && c.keyBits == 0 {
					c.keyBits = ent.KeyBits[0]
				}
				if cl.iterations > 0 && primary {
					c.iterations = cl.iterations
				}
				if cl.curve != "" {
					if curve, found := kb.Resolve(cl.curve); found && curve.Type == "curve" {
						c.curve = curve.ID
					} else {
						c.notes = append(c.notes, "unresolved curve: "+cl.curve)
					}
				}
				if cl.signatureOID != "" {
					if sig, found := kb.ResolveOID(cl.signatureOID); found {
						c.role = "sign"
						c.extra = append(c.extra, sig)
						for _, part := range kb.Parts(sig.ID) {
							if hash, found := kb.Entity(part.Entity); found && hash.Type == knowledge.TypeHash {
								c.hash = hash.ID
								c.extra = append(c.extra, hash)
							}
						}
					}
				}
				if cl.hashOID != "" {
					if hash, found := kb.ResolveOID(cl.hashOID); found {
						if hash.Type == knowledge.TypeHash {
							c.hash = hash.ID
						} else {
							for _, part := range kb.Parts(hash.ID) {
								if he, found := kb.Entity(part.Entity); found && he.Type == knowledge.TypeHash {
									c.hash = he.ID
									break
								}
							}
						}
					}
				}
			}
		}
	}
	if len(comps) == 0 {
		base.Status = finding.StatusUnknown
		base.Confidence = "low"
		base.Detail = cl.unknown
		if !cl.omitName && cl.identifier != "" {
			base.UnknownNames = []string{cl.identifier}
		}
		if cl.unknownRule != "" {
			base.Rule = cl.unknownRule
		}
		return []finding.Finding{base}
	}
	if cl.primaryOnly {
		comps = []comp{comps[primaryIndex(comps)]}
	} else if cl.firstOnly {
		comps = comps[:1]
	}
	var out []finding.Finding
	for _, c := range comps {
		f := fc.e.ix.toFinding(c)
		f.Rule, f.File, f.Line, f.Col = base.Rule, base.File, base.Line, base.Col
		f.Function, f.Evidence, f.Confidence, f.Context = base.Function, base.Evidence, base.Confidence, base.Context
		f.Detail = base.Detail
		if cl.partDetail && c.from != "" {
			f.Detail = joinNonEmpty("part of "+c.from, base.Detail)
		}
		out = append(out, f)
	}
	return out
}
