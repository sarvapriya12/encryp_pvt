package scan

import (
	"fmt"
	"strconv"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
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
		if facts["keystore"] != "" {
			out = append(out, fc.keystoreFindings(o, ctx, facts)...)
			continue
		}
		if facts["kind"] == "crl" {
			if f, ok := fc.crlFinding(o, ctx, facts["signature_oid"]); ok {
				out = append(out, f)
			}
			continue
		}
		if facts["cipher"] != "" {
			out = append(out, fc.legacyPEMFinding(o, ctx, facts))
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

// legacyPEMFinding reports the cipher named by the DEK-Info header of a
// traditional encrypted PEM block. The key type is inside the encryption and
// stays unknown; the cipher is a stated fact. The scheme derives its key with a
// single MD5 pass (OpenSSL EVP_BytesToKey) and no authentication.
func (fc *fileCtx) legacyPEMFinding(o observe.Observation, ctx string, facts map[string]string) finding.Finding {
	const note = "the key type is inside the encryption; the legacy PEM scheme derives the key with one MD5 pass and does not authenticate the data"
	// The header names "<cipher>-<mode>" (DES-EDE3-CBC). Try the whole name, then
	// the name before its last dash with the part after it as the mode; each
	// part resolves as a whole name against the knowledge base.
	name := facts["cipher"]
	ent, ok := fc.e.ix.kb.Resolve(name)
	var modeEnt knowledge.Entity
	haveMode := false
	if !ok {
		if i := strings.LastIndex(name, "-"); i > 0 {
			if m, mok := fc.e.ix.kb.Resolve(name[i+1:]); mok && fc.e.ix.isMode(m) {
				if e2, eok := fc.e.ix.kb.Resolve(name[:i]); eok {
					ent, ok, modeEnt, haveMode = e2, true, m, true
				}
			}
		}
	}
	if !ok {
		return finding.Finding{Rule: "pem.legacy-encrypted", File: o.File, Line: o.Line, Col: o.Col,
			Status: finding.StatusUnknown, Evidence: "called", Confidence: "low", Context: ctx, Role: "encrypt",
			Detail: fmt.Sprintf("private key encrypted with %q, which is not in the knowledge base; %s", name, note)}
	}
	c := fc.e.ix.single(ent, "encrypt")
	if haveMode && c.mode == "" {
		c.mode = modeEnt.ID
		c.extra = append(c.extra, modeEnt)
	}
	f := fc.e.ix.toFinding(c)
	f.Rule, f.File, f.Line, f.Col = "pem.legacy-encrypted", o.File, o.Line, o.Col
	f.Evidence, f.Confidence, f.Context = "called", "high", ctx
	f.Detail = "private key encrypted with " + facts["cipher"] + " (DEK-Info header); " + note
	return f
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
