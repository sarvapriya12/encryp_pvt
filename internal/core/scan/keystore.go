package scan

import (
	"fmt"
	"strconv"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
)

// keystoreFindings turns keystore observations from the keystore reader into
// findings, resolving every stated OID through the knowledge base and reporting
// unknown when no algorithm is stated or an OID is unrecognized.
func (fc *fileCtx) keystoreFindings(o observe.Observation, ctx string, facts map[string]string) []finding.Finding {
	kind := facts["keystore"]
	if kind == "" {
		kind = "unknown"
	}
	rule := "keystore." + kind

	switch o.Value {
	case "error":
		msg := facts["error"]
		if msg == "" {
			msg = "corrupt or unreadable keystore"
		}
		return []finding.Finding{{
			Rule: rule, File: o.File, Line: o.Line, Col: o.Col,
			Status: finding.StatusUnknown, Evidence: "called", Confidence: "low", Context: ctx,
			Detail: msg,
		}}

	case "store":
		return []finding.Finding{{
			Rule: rule, File: o.File, Line: o.Line, Col: o.Col,
			Status: finding.StatusUnknown, Evidence: "called", Confidence: "low", Context: ctx,
			Detail: keystoreStoreDetail(kind, facts),
		}}

	case "legacy-pbe":
		return fc.keystorePBEFindings(o, ctx, rule, facts)

	case "pbes2":
		return fc.keystorePBES2Findings(o, ctx, rule, facts)

	case "mac":
		return fc.keystoreMACFindings(o, ctx, rule, facts)
	}

	return []finding.Finding{{
		Rule: rule, File: o.File, Line: o.Line, Col: o.Col,
		Status: finding.StatusUnknown, Evidence: "called", Confidence: "low", Context: ctx,
		Detail: keystoreStoreDetail(kind, facts),
	}}
}

func keystoreStoreDetail(kind string, facts map[string]string) string {
	detail := kind + " keystore"
	if ver := facts["version"]; ver != "" {
		detail += " (v" + ver
		if entries := facts["entries"]; entries != "" {
			detail += ", " + entries + " entries"
		}
		detail += ")"
	}
	return detail + "; no algorithm OIDs stated in outer keystore structure"
}

func parsePositiveInt(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func (fc *fileCtx) keystorePBEFindings(o observe.Observation, ctx, rule string, facts map[string]string) []finding.Finding {
	oid := facts["oid"]
	container := facts["container"]
	iters := parsePositiveInt(facts["iterations"])
	ent, ok := fc.e.ix.kb.ResolveOID(oid)
	if !ok {
		return []finding.Finding{{
			Rule: rule, File: o.File, Line: o.Line, Col: o.Col,
			Status: finding.StatusUnknown, Role: "encrypt", Evidence: "called", Confidence: "low", Context: ctx,
			Detail:       fmt.Sprintf("keystore %s protection OID %s is not in the knowledge base", container, oid),
			UnknownNames: nonEmptySlice(oid),
		}}
	}
	detail := fmt.Sprintf("keystore %s protection OID %s", container, oid)
	if iters > 0 {
		detail += fmt.Sprintf(" (%d iterations)", iters)
	}
	comps := fc.e.ix.expand(ent, "encrypt")
	var out []finding.Finding
	for _, c := range comps {
		if c.primary || len(comps) == 1 {
			if len(ent.KeyBits) == 1 && c.keyBits == 0 {
				c.keyBits = ent.KeyBits[0]
			}
			if iters > 0 {
				c.iterations = iters
			}
		}
		out = append(out, fc.emitKeystoreComp(o, ctx, rule, c, detail))
	}
	return out
}

func (fc *fileCtx) keystorePBES2Findings(o observe.Observation, ctx, rule string, facts map[string]string) []finding.Finding {
	container := facts["container"]
	var out []finding.Finding

	if oid := facts["oid"]; oid != "" && facts["kdf_oid"] == "" && facts["cipher_oid"] == "" {
		return []finding.Finding{{
			Rule: rule, File: o.File, Line: o.Line, Col: o.Col,
			Status: finding.StatusUnknown, Role: "encrypt", Evidence: "called", Confidence: "low", Context: ctx,
			Detail: fmt.Sprintf("keystore %s protection OID %s parameters could not be read", container, oid),
		}}
	}

	if kdfOID := facts["kdf_oid"]; kdfOID != "" {
		iters := parsePositiveInt(facts["kdf_iterations"])
		prfOID := facts["prf_oid"]
		kdfEnt, ok := fc.e.ix.kb.ResolveOID(kdfOID)
		if !ok {
			out = append(out, finding.Finding{
				Rule: rule, File: o.File, Line: o.Line, Col: o.Col,
				Status: finding.StatusUnknown, Role: "kdf", Evidence: "called", Confidence: "low", Context: ctx,
				Detail:       fmt.Sprintf("keystore %s KDF OID %s is not in the knowledge base", container, kdfOID),
				UnknownNames: nonEmptySlice(kdfOID),
			})
		} else {
			c := fc.e.ix.single(kdfEnt, "kdf")
			c.iterations = iters
			detail := fmt.Sprintf("keystore %s KDF OID %s", container, kdfOID)
			if iters > 0 {
				detail += fmt.Sprintf(" (%d iterations)", iters)
			}
			var prfFindings []finding.Finding
			if prfOID != "" {
				if prfEnt, pok := fc.e.ix.kb.ResolveOID(prfOID); pok {
					if prfEnt.Type == "hash" {
						c.hash = prfEnt.ID
					} else {
						for _, part := range fc.e.ix.kb.Parts(prfEnt.ID) {
							if he, hok := fc.e.ix.kb.Entity(part.Entity); hok && he.Type == "hash" {
								c.hash = he.ID
								break
							}
						}
					}
					prfDetail := fmt.Sprintf("keystore %s KDF PRF OID %s", container, prfOID)
					for _, pc := range fc.e.ix.expand(prfEnt, "mac") {
						prfFindings = append(prfFindings, fc.emitKeystoreComp(o, ctx, rule, pc, prfDetail))
					}
				} else {
					prfFindings = append(prfFindings, finding.Finding{
						Rule: rule, File: o.File, Line: o.Line, Col: o.Col,
						Status: finding.StatusUnknown, Role: "mac", Evidence: "called", Confidence: "low", Context: ctx,
						Detail:       fmt.Sprintf("keystore %s KDF PRF OID %s is not in the knowledge base", container, prfOID),
						UnknownNames: nonEmptySlice(prfOID),
					})
				}
			} else if facts["prf_default"] == "true" {
				detail += "; PRF omitted (format default applies)"
			}
			out = append(out, fc.emitKeystoreComp(o, ctx, rule, c, detail))
			out = append(out, prfFindings...)
		}
	}

	if cipherOID := facts["cipher_oid"]; cipherOID != "" {
		cEnt, ok := fc.e.ix.kb.ResolveOID(cipherOID)
		if !ok {
			out = append(out, finding.Finding{
				Rule: rule, File: o.File, Line: o.Line, Col: o.Col,
				Status: finding.StatusUnknown, Role: "encrypt", Evidence: "called", Confidence: "low", Context: ctx,
				Detail:       fmt.Sprintf("keystore %s encryption cipher OID %s is not in the knowledge base", container, cipherOID),
				UnknownNames: nonEmptySlice(cipherOID),
			})
		} else {
			detail := fmt.Sprintf("keystore %s encryption cipher OID %s", container, cipherOID)
			comps := fc.e.ix.expand(cEnt, "encrypt")
			for _, c := range comps {
				if (c.primary || len(comps) == 1) && len(cEnt.KeyBits) == 1 && c.keyBits == 0 {
					c.keyBits = cEnt.KeyBits[0]
				}
				out = append(out, fc.emitKeystoreComp(o, ctx, rule, c, detail))
			}
		}
	}
	return out
}

func (fc *fileCtx) keystoreMACFindings(o observe.Observation, ctx, rule string, facts map[string]string) []finding.Finding {
	oid := facts["mac_oid"]
	iters := parsePositiveInt(facts["iterations"])
	ent, ok := fc.e.ix.kb.ResolveOID(oid)
	if !ok {
		return []finding.Finding{{
			Rule: rule, File: o.File, Line: o.Line, Col: o.Col,
			Status: finding.StatusUnknown, Role: "mac", Evidence: "called", Confidence: "low", Context: ctx,
			Detail:       fmt.Sprintf("keystore MacData digest OID %s is not in the knowledge base", oid),
			UnknownNames: nonEmptySlice(oid),
		}}
	}
	c := fc.e.ix.single(ent, "mac")
	c.iterations = iters
	detail := fmt.Sprintf("keystore MacData integrity digest OID %s", oid)
	if iters > 0 {
		detail += fmt.Sprintf(" (%d iterations)", iters)
	}
	return []finding.Finding{fc.emitKeystoreComp(o, ctx, rule, c, detail)}
}

func (fc *fileCtx) emitKeystoreComp(o observe.Observation, ctx, rule string, c comp, detail string) finding.Finding {
	f := fc.e.ix.toFinding(c)
	f.Rule, f.File, f.Line, f.Col = rule, o.File, o.Line, o.Col
	f.Evidence, f.Context, f.Confidence = "called", ctx, "high"
	if c.from != "" {
		f.Detail = joinNonEmpty("part of "+c.from, detail)
	} else {
		f.Detail = detail
	}
	return f
}

func nonEmptySlice(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
