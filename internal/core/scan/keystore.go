package scan

import (
	"fmt"
	"strconv"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
)

// keystoreFindings maps decoded outer keystore facts to claims. OIDs are
// resolved, components expanded, and findings built by assembleAssetClaim.
func (fc *fileCtx) keystoreFindings(o observe.Observation, ctx string, facts map[string]string) []finding.Finding {
	detail := fc.e.ix.kb.AssetDetail
	kind := facts["keystore"]
	if kind == "" {
		kind = "unknown"
	}
	base := assetClaim{
		at: o, rule: fc.e.ix.kb.AssetRule("keystore_prefix") + kind, evidence: "called",
		confidence: "high", context: ctx,
	}
	emit := func(c assetClaim) []finding.Finding { return fc.assembleAssetClaim(c) }
	container := facts["container"]
	switch o.Value {
	case "error":
		base.confidence = "low"
		base.detail = facts["error"]
		if base.detail == "" {
			base.detail = detail("keystore_error")
		}
		return emit(base)
	case "store":
		base.confidence = "low"
		base.detail = keystoreStoreDetail(kind, facts, detail)
		return emit(base)
	case "legacy-pbe":
		oid := facts["oid"]
		base.lookup, base.identifier, base.role = "oid", oid, "encrypt"
		base.allParts, base.entityBits, base.partDetail = true, true, true
		base.iterations = parsePositiveInt(facts["iterations"])
		base.detail = fmt.Sprintf(detail("keystore_protection"), container, oid)
		if base.iterations > 0 {
			base.detail += fmt.Sprintf(detail("keystore_iterations"), base.iterations)
		}
		base.unknown = fmt.Sprintf(detail("keystore_protection"), container, oid) + detail("keystore_unknown_oid")
		return emit(base)
	case "pbes2":
		return fc.keystorePBES2Claims(base, facts)
	case "mac":
		oid := facts["mac_oid"]
		base.lookup, base.identifier, base.role = "oid", oid, "mac"
		base.iterations = parsePositiveInt(facts["iterations"])
		base.detail = fmt.Sprintf(detail("keystore_mac"), oid)
		if base.iterations > 0 {
			base.detail += fmt.Sprintf(detail("keystore_iterations"), base.iterations)
		}
		base.unknown = fmt.Sprintf(detail("keystore_mac_unknown"), oid)
		return emit(base)
	}
	base.confidence = "low"
	base.detail = keystoreStoreDetail(kind, facts, detail)
	return emit(base)
}

func (fc *fileCtx) keystorePBES2Claims(base assetClaim, facts map[string]string) []finding.Finding {
	detail := fc.e.ix.kb.AssetDetail
	container := facts["container"]
	if oid := facts["oid"]; oid != "" && facts["kdf_oid"] == "" && facts["cipher_oid"] == "" {
		base.confidence, base.role = "low", "encrypt"
		base.detail = fmt.Sprintf(detail("keystore_pbes2_unreadable"), container, oid)
		return fc.assembleAssetClaim(base)
	}
	var out []finding.Finding
	if oid := facts["kdf_oid"]; oid != "" {
		kdf := base
		kdf.lookup, kdf.identifier, kdf.role = "oid", oid, "kdf"
		kdf.iterations = parsePositiveInt(facts["kdf_iterations"])
		kdf.hashOID = facts["prf_oid"]
		kdf.detail = fmt.Sprintf(detail("keystore_kdf"), container, oid)
		if kdf.iterations > 0 {
			kdf.detail += fmt.Sprintf(detail("keystore_iterations"), kdf.iterations)
		}
		if kdf.hashOID == "" && facts["prf_default"] == "true" {
			kdf.detail += detail("keystore_prf_default")
		}
		kdf.unknown = fmt.Sprintf(detail("keystore_kdf"), container, oid) + detail("keystore_unknown_oid")
		found := fc.assembleAssetClaim(kdf)
		out = append(out, found...)
		// The PRF is a part of a KDF only when its KDF is recognized.
		if len(found) > 0 && found[0].Status == finding.StatusResolved && kdf.hashOID != "" {
			prf := base
			prf.lookup, prf.identifier, prf.role, prf.allParts, prf.partDetail = "oid", kdf.hashOID, "mac", true, true
			prf.detail = fmt.Sprintf(detail("keystore_prf"), container, kdf.hashOID)
			prf.unknown = prf.detail + detail("keystore_unknown_oid")
			out = append(out, fc.assembleAssetClaim(prf)...)
		}
	}
	if oid := facts["cipher_oid"]; oid != "" {
		cipher := base
		cipher.lookup, cipher.identifier, cipher.role, cipher.allParts = "oid", oid, "encrypt", true
		cipher.entityBits, cipher.partDetail = true, true
		cipher.detail = fmt.Sprintf(detail("keystore_cipher"), container, oid)
		cipher.unknown = cipher.detail + detail("keystore_unknown_oid")
		out = append(out, fc.assembleAssetClaim(cipher)...)
	}
	return out
}

func keystoreStoreDetail(kind string, facts map[string]string, text func(string) string) string {
	detail := fmt.Sprintf(text("keystore_store"), kind)
	if ver := facts["version"]; ver != "" {
		detail += fmt.Sprintf(text("keystore_store_version"), ver)
		if entries := facts["entries"]; entries != "" {
			detail += fmt.Sprintf(text("keystore_store_entries"), entries)
		}
		detail += ")"
	}
	return detail + text("keystore_store_suffix")
}

func parsePositiveInt(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}
