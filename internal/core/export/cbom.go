package export

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
)

// asset collects the findings that are the same cryptographic asset.
type asset struct {
	first finding.Finding
	all   []finding.Finding
}

func assetKey(f finding.Finding) string {
	return strings.Join([]string{f.Status, Describe(f), f.Primitive}, "\x00")
}

// CBOM writes a CycloneDX 1.7 bill of materials of the cryptographic assets.
// Signals (possible missing protection) are not assets; they are only counted
// in the metadata. Ambiguous and unknown findings are listed as such.
func CBOM(w io.Writer, kb *knowledge.KB, doc finding.Document, version string) error {
	assets := map[string]*asset{}
	signals := 0
	for _, f := range doc.Findings {
		if f.IsSignal() && f.Algorithm == "" {
			signals++
			continue
		}
		k := assetKey(f)
		a := assets[k]
		if a == nil {
			a = &asset{first: f}
			assets[k] = a
		}
		a.all = append(a.all, f)
	}
	keys := make([]string, 0, len(assets))
	for k := range assets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	components := []m{}
	for i, k := range keys {
		c := component(kb, assets[k])
		c["bom-ref"] = fmt.Sprintf("crypto-%04d", i+1)
		components = append(components, c)
	}
	tool := m{"type": "application", "name": "encrypp-inv"}
	if version != "" {
		tool["version"] = version
	}
	metadataProps := []m{{"name": "encrypp-inv:signalsNotListed", "value": fmt.Sprint(signals)}}
	for _, gap := range doc.Coverage {
		metadataProps = append(metadataProps, m{"name": "encrypp-inv:coverageGap", "value": gap.File + ": " + gap.Reason})
	}
	for _, lead := range doc.Leads {
		name := "encrypp-inv:dependencyLead"
		if lead.Kind == finding.LeadUnmodeledCall {
			name = "encrypp-inv:unmodeledCallLead"
		}
		metadataProps = append(metadataProps, m{"name": name, "value": fmt.Sprintf("%s:%d %s", lead.File, lead.Line, lead.Detail)})
	}
	return encode(w, m{
		"$schema":     "http://cyclonedx.org/schema/bom-1.7.schema.json",
		"bomFormat":   "CycloneDX",
		"specVersion": "1.7",
		"version":     1,
		"metadata": m{
			"tools":      m{"components": []m{tool}},
			"properties": metadataProps,
		},
		"components": components,
	})
}

func component(kb *knowledge.KB, a *asset) m {
	f := a.first
	var props []m
	prop := func(name string, values []string) {
		values = slices.DeleteFunc(values, func(v string) bool { return v == "" })
		slices.Sort(values)
		values = slices.Compact(values)
		if len(values) > 0 {
			props = append(props, m{"name": "encrypp-inv:" + name, "value": strings.Join(values, "; ")})
		}
	}
	var flags, evidence, severities, advice, details, triage, triageReasons, severityReasons, kinds, traceStatuses []string
	occurrences := []m{}
	for _, x := range a.all {
		flags = append(flags, x.Flags...)
		triage = append(triage, x.Triage)
		triageReasons = append(triageReasons, x.TriageReason)
		severityReasons = append(severityReasons, x.SeverityReason)
		kinds = append(kinds, x.Kind)
		traceStatuses = append(traceStatuses, x.TraceStatus)
		if x.Evidence != "" {
			evidence = append(evidence, x.Evidence)
		}
		if x.Severity != "" {
			severities = append(severities, x.Severity)
		}
		advice = append(advice, Advice(x)...)
		if x.Status != finding.StatusResolved && x.Detail != "" {
			details = append(details, x.Detail)
		}
		o := m{"location": x.File, "additionalContext": x.Rule}
		if x.Line > 0 {
			o["line"] = x.Line
		}
		if x.Col > 0 {
			o["offset"] = x.Col
		}
		if x.Function != "" {
			o["symbol"] = x.Function
		}
		occurrences = append(occurrences, o)
	}
	sort.Slice(severities, func(i, j int) bool { return advise.Rank(severities[i]) < advise.Rank(severities[j]) })
	if len(severities) > 1 {
		severities = severities[:1] // the most urgent occurrence speaks for the asset
	}
	prop("status", []string{f.Status})
	prop("flags", flags)
	prop("evidence", evidence)
	prop("severity", severities)
	prop("advice", advice)
	prop("detail", details)
	prop("kind", kinds)
	prop("triage", triage)
	prop("triage-reason", triageReasons)
	prop("severity-reason", severityReasons)
	prop("trace-status", traceStatuses)

	c := m{"name": Describe(f), "evidence": m{"occurrences": occurrences}, "properties": props}
	// A named library is a dependency, not an algorithm in use.
	if f.Status == finding.StatusResolved && f.Primitive == "library" {
		c["type"] = "library"
		return c
	}
	c["type"] = "cryptographic-asset"
	c["cryptoProperties"] = cryptoProperties(kb, f)
	return c
}

func cryptoProperties(kb *knowledge.KB, f finding.Finding) m {
	if f.Status != finding.StatusResolved {
		return m{"assetType": "algorithm", "algorithmProperties": m{"primitive": "unknown"}}
	}
	if f.Primitive == "protocol" {
		name, version, _ := strings.Cut(f.Algorithm, "-")
		kind := strings.ToLower(name)
		if !slices.Contains([]string{"tls", "ssh", "dtls", "quic", "ipsec", "ike"}, kind) {
			kind = "other"
		}
		p := m{"type": kind}
		if version != "" {
			p["version"] = version
		}
		return m{"assetType": "protocol", "protocolProperties": p}
	}
	p := m{"primitive": cbomPrimitive(f.Primitive)}
	if f.Mode != "" {
		p["mode"] = oneOf(strings.ToLower(f.Mode), "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr")
	}
	if f.Padding != "" {
		p["padding"] = cbomPadding(f.Padding)
	}
	if f.KeyBits > 0 {
		p["parameterSetIdentifier"] = fmt.Sprint(f.KeyBits)
	}
	if f.Curve != "" {
		p["curve"] = f.Curve
	}
	if fn := cryptoFunction(f.Role); fn != "" {
		p["cryptoFunctions"] = []string{fn}
	}
	out := m{"assetType": "algorithm", "algorithmProperties": p}
	if e, ok := kb.Entity(f.Algorithm); ok {
		// With several key sizes the entity's figure is only the smallest, so
		// it would understate (or overstate) this use.
		if e.SecurityBits > 0 && len(e.KeyBits) <= 1 {
			p["classicalSecurityLevel"] = e.SecurityBits
		}
		if kb.EffectiveQuantum(e.ID) == "shor-vulnerable" {
			p["nistQuantumSecurityLevel"] = 0
		}
		// An identifier of the bare algorithm would be wrong for a variant.
		if len(e.OIDs) == 1 && f.Mode == "" && f.Padding == "" && f.Curve == "" && f.Hash == "" {
			out["oid"] = e.OIDs[0]
		}
	}
	return out
}

func oneOf(v string, allowed ...string) string {
	if slices.Contains(allowed, v) {
		return v
	}
	return "other"
}

func cbomPrimitive(p string) string {
	switch p {
	case "key-agreement":
		return "key-agree"
	case "":
		return "unknown"
	}
	return oneOf(p, "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
		"key-agree", "kem", "ae", "combiner", "key-wrap", "unknown")
}

func cbomPadding(p string) string {
	l := strings.ToLower(p)
	switch {
	case strings.Contains(l, "oaep"):
		return "oaep"
	case strings.Contains(l, "pkcs1") && strings.Contains(l, "v1"):
		return "pkcs1v15"
	case strings.HasPrefix(l, "pkcs5"):
		return "pkcs5"
	case strings.HasPrefix(l, "pkcs7"):
		return "pkcs7"
	case l == "nopadding" || l == "none" || l == "raw":
		return "raw"
	}
	return "other"
}

func cryptoFunction(role string) string {
	switch role {
	case "encrypt":
		return "encrypt"
	case "sign":
		return "sign"
	case "hash":
		return "digest"
	case "mac":
		return "tag"
	case "kdf":
		return "keyderive"
	case "rng":
		return "generate"
	}
	return ""
}
