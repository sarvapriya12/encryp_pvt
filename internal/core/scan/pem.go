package scan

import (
	"fmt"
	"strconv"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
)

// pemFindings translates decoded PEM/DER and keystore observations into
// claims. Only the shared assembler turns them into findings.
func (fc *fileCtx) pemFindings(ctx string) []finding.Finding {
	var out []finding.Finding
	for _, o := range fc.obs {
		if o.Kind != observe.KindPEM {
			continue
		}
		facts := map[string]string{}
		for _, a := range o.Args {
			facts[a.Name] = a.Value
		}
		if facts["keystore"] != "" {
			out = append(out, fc.keystoreFindings(o, ctx, facts)...)
			continue
		}
		cl := assetClaim{at: o, evidence: "called", confidence: "high", context: ctx}
		rule := fc.e.ix.kb.AssetRule
		detail := fc.e.ix.kb.AssetDetail
		switch {
		case facts["kind"] == "crl":
			oid := facts["signature_oid"]
			cl.rule, cl.role, cl.lookup, cl.identifier, cl.crlParts = rule("pem_crl"), "sign", "oid", oid, true
			cl.detail = fmt.Sprintf(detail("pem_crl"), oid)
			cl.unknown = fmt.Sprintf(detail("pem_crl_unknown"), oid)
		case facts["cipher"] != "":
			name := facts["cipher"]
			note := detail("pem_legacy_note")
			cl.rule, cl.role, cl.lookup, cl.identifier, cl.primaryOnly = rule("pem_legacy"), "encrypt", "pem-dek", name, true
			cl.detail = fmt.Sprintf(detail("pem_legacy"), name, note)
			cl.unknown = fmt.Sprintf(detail("pem_legacy_unknown"), name, note)
		default:
			cl.rule, cl.unknownRule, cl.lookup, cl.identifier, cl.roleFromType = rule("pem_der_key"), rule("pem_key_type"), "key", facts["key_type"], true
			cl.keyBits, _ = strconv.Atoi(facts["key_bits"])
			cl.curve, cl.signatureOID = facts["curve"], facts["signature_oid"]
			cl.detail = detail("pem_der")
			if cl.signatureOID != "" {
				cl.detail += fmt.Sprintf(detail("pem_der_signature"), cl.signatureOID)
			}
			cl.unknown = unknownKeyDetail(facts, detail)
			cl.omitName = facts["what"] == "encrypted private key"
		}
		out = append(out, fc.assembleAssetClaim(cl)...)
	}
	return out
}

func unknownKeyDetail(facts map[string]string, detail func(string) string) string {
	switch {
	case facts["what"] == "encrypted private key":
		return fmt.Sprintf(detail("pem_unknown_encrypted"), facts["key_type"])
	case facts["key_type"] == "":
		return detail("pem_unknown_unreadable")
	}
	return fmt.Sprintf(detail("pem_unknown_type"), facts["key_type"])
}
