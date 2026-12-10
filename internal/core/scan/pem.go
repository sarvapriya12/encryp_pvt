package scan

import (
	"fmt"
	"strconv"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
)

// pemFindings turns the DER facts supplied by the PEM reader into findings.
// Every algorithm name and signature OID resolves through the knowledge base;
// the PEM label itself is never treated as proof of a key type.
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
		if facts["kind"] == "crl" {
			if f, ok := fc.crlFinding(o, ctx, facts["signature_oid"]); ok {
				out = append(out, f)
			}
			continue
		}
		typ, ok := fc.e.ix.kb.Resolve(facts["key_type"])
		if !ok {
			typ, ok = fc.e.ix.kb.ResolveIn("ssh", facts["key_type"])
		}
		if !ok {
			typ, ok = fc.e.ix.kb.ResolveOID(facts["key_type"])
		}
		if !ok {
			out = append(out, finding.Finding{Rule: "pem.key-type", File: o.File, Line: o.Line, Col: o.Col,
				Status: finding.StatusUnknown, Evidence: "called", Confidence: "low", Context: ctx,
				Detail: unknownKeyDetail(facts)})
			continue
		}
		role := "encrypt"
		if typ.Type == "signature" {
			role = "sign"
		}
		c := fc.e.ix.single(typ, role)
		if bits, err := strconv.Atoi(facts["key_bits"]); err == nil && bits > 0 {
			c.keyBits = bits
		}
		if name := facts["curve"]; name != "" {
			if curve, ok := fc.e.ix.kb.Resolve(name); ok && curve.Type == "curve" {
				c.curve = curve.ID
			} else {
				c.notes = append(c.notes, "unresolved curve: "+name)
			}
		}
		if oid := facts["signature_oid"]; oid != "" {
			if sig, ok := fc.e.ix.kb.ResolveOID(oid); ok {
				c.role = "sign"
				c.extra = append(c.extra, sig)
				for _, part := range fc.e.ix.kb.Parts(sig.ID) {
					if hash, ok := fc.e.ix.kb.Entity(part.Entity); ok && hash.Type == "hash" {
						c.hash = hash.ID
						c.extra = append(c.extra, hash)
					}
				}
			}
		}
		f := fc.e.ix.toFinding(c)
		f.Rule, f.File, f.Line, f.Col = "pem.der-key", o.File, o.Line, o.Col
		f.Evidence, f.Confidence, f.Context = "called", "high", ctx
		f.Detail = "key type and parameters parsed from DER"
		if facts["signature_oid"] != "" {
			f.Detail += "; certificate signature OID " + facts["signature_oid"]
		}
		out = append(out, f)
	}
	return out
}

// crlFinding reports the signature algorithm of a revocation list, which holds
// no key.
func (fc *fileCtx) crlFinding(o observe.Observation, ctx, oid string) (finding.Finding, bool) {
	sig, ok := fc.e.ix.kb.ResolveOID(oid)
	if !ok {
		return finding.Finding{Rule: "pem.crl-signature", File: o.File, Line: o.Line, Col: o.Col, Status: finding.StatusUnknown,
			Evidence: "called", Confidence: "low", Context: ctx, Role: "sign",
			Detail: fmt.Sprintf("certificate revocation list signed with an algorithm that is not known (OID %s)", oid)}, true
	}
	c := fc.e.ix.single(sig, "sign")
	for _, part := range fc.e.ix.kb.Parts(sig.ID) {
		if e, ok := fc.e.ix.kb.Entity(part.Entity); ok && e.Type == "hash" {
			c.hash = e.ID
		} else if ok {
			c = fc.e.ix.single(e, "sign")
		}
	}
	f := fc.e.ix.toFinding(c)
	f.Rule, f.File, f.Line, f.Col = "pem.crl-signature", o.File, o.Line, o.Col
	f.Evidence, f.Confidence, f.Context = "called", "high", ctx
	f.Detail = "signature algorithm of a certificate revocation list; OID " + oid
	return f, true
}

func unknownKeyDetail(facts map[string]string) string {
	switch {
	case facts["what"] == "encrypted private key":
		return fmt.Sprintf("encrypted private key (protection OID %s): the key type is inside the encryption", facts["key_type"])
	case facts["key_type"] == "":
		return "the key in this DER structure uses an algorithm that could not be read"
	}
	return fmt.Sprintf("DER key type %q is not in the knowledge base", facts["key_type"])
}
