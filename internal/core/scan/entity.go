package scan

import (
	"slices"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
)

// comp is one component of a resolved use: the algorithm (or primitive) with
// the attributes read from the entity and the binding's parameters. It becomes
// one finding.
type comp struct {
	ent       knowledge.Entity // the entity this component stands for
	algorithm string           // family name; empty for a mode that waits for its cipher
	mode      string
	keyBits   int
	// iterations is the work factor of a password-based derivation.
	iterations int
	curve      string
	hash       string
	padding    string
	role       string
	// extra are entities that add facts to the finding (the mode entity of AES+GCM).
	extra []knowledge.Entity
	// from names the composite this component was split from.
	from    string
	primary bool
	// notes are parameters with no finding field (iterations=600000) and
	// parameters that could not be read; they go into the finding's detail.
	notes []string
	// derived says that something other than a literal or a fixed binding
	// produced a fact (folded constant, correlation, default): confidence drops.
	derived bool
}

// modeOnly is a mode of operation that has not found its cipher yet.
func (c comp) modeOnly() bool { return c.algorithm == "" && c.mode != "" }

// family maps an entity to the name a finding reports, plus a key size and
// padding when the entity is a parameter set of a parent. It does not climb
// parents in general: SHA-256 stays SHA-256 (the scorer's family key is the
// entity id), but AES-256, a key-size variant of AES (same type, one key size
// that the parent lists among several), is reported as AES with key_bits 256
// (XChaCha20-Poly1305 shares its parent's only key size, so it is a different
// construction and keeps its own name), and an RSA
// padding scheme is reported as RSA with that padding.
func (ix *Index) family(e knowledge.Entity) (alg string, keyBits int, padding string) {
	alg = e.ID
	if e.Parent == "" {
		return
	}
	par, ok := ix.kb.Entity(e.Parent)
	if !ok {
		return
	}
	switch {
	case e.Type == "padding":
		a, k, _ := ix.family(par)
		return a, k, e.ID
	case e.Type == par.Type && len(e.KeyBits) == 1 && len(par.KeyBits) > 1 && containsInt(par.KeyBits, e.KeyBits[0]):
		a, _, _ := ix.family(par)
		return a, e.KeyBits[0], ""
	}
	return
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// isMode reports whether the entity names a mode of operation.
func (ix *Index) isMode(e knowledge.Entity) bool {
	return e.Type == "mode" || ix.modeLike[e.ID]
}

// hasMode reports whether expanding e already supplies a mode of operation.
func (ix *Index) hasMode(e knowledge.Entity) bool {
	if ix.isMode(e) {
		return true
	}
	for _, c := range ix.expand(e, "") {
		if c.mode != "" {
			return true
		}
	}
	return false
}

// single builds the component of one entity.
func (ix *Index) single(e knowledge.Entity, role string) comp {
	c := comp{ent: e, role: role}
	if ix.isMode(e) {
		c.mode = e.ID
		return c
	}
	c.algorithm, c.keyBits, c.padding = ix.family(e)
	return c
}

// expand turns a resolved entity into components. A composite (type
// composite-*) is decomposed through the knowledge base's composed_of
// relation: modes fold into their block cipher (AES + GCM is one component,
// AES with mode GCM), every other part becomes a component of its own with the
// role the relation gives it. The component whose role is the binding's role
// is the primary one and records the hash part in its hash field. A plain
// entity gives one component; when a relation lists a hash among its parts
// (HMAC-SHA-256), that hash is recorded in the hash field.
func (ix *Index) expand(e knowledge.Entity, bindRole string) []comp {
	parts := ix.kb.Parts(e.ID)
	// A hybrid KEM is one negotiated group. Splitting it would incorrectly
	// present the classical component as a separate, standalone choice.
	if e.Type == "composite-kem" {
		return []comp{ix.single(e, bindRole)}
	}
	if len(parts) == 0 || !strings.HasPrefix(e.Type, "composite-") {
		c := ix.single(e, bindRole)
		for _, p := range parts {
			if pe, ok := ix.kb.Entity(p.Entity); ok && pe.Type == "hash" && c.hash == "" {
				c.hash = pe.ID
			}
		}
		return []comp{c}
	}
	var comps []comp
	for _, p := range parts {
		pe, ok := ix.kb.Entity(p.Entity)
		if !ok {
			continue
		}
		c := ix.single(pe, p.Role)
		c.from = e.ID
		comps = append(comps, c)
	}
	// Fold modes into the nearest block cipher (before it, else after it).
	for i := 0; i < len(comps); i++ {
		if !comps[i].modeOnly() {
			continue
		}
		k := -1
		for j := i - 1; j >= 0 && k < 0; j-- {
			if comps[j].ent.Type == "block-cipher" && comps[j].mode == "" {
				k = j
			}
		}
		for j := i + 1; j < len(comps) && k < 0; j++ {
			if comps[j].ent.Type == "block-cipher" && comps[j].mode == "" {
				k = j
			}
		}
		if k < 0 {
			continue
		}
		comps[k].mode = comps[i].mode
		comps[k].extra = append(comps[k].extra, comps[i].ent)
		comps = append(comps[:i], comps[i+1:]...)
		i--
	}
	if len(comps) == 1 {
		comps[0].primary = true
		return comps
	}
	pi := -1
	for i, c := range comps {
		if c.role == bindRole {
			pi = i
			break
		}
	}
	if pi >= 0 {
		comps[pi].primary = true
		if comps[pi].ent.Type != "hash" {
			for i, c := range comps {
				if i != pi && c.ent.Type == "hash" {
					comps[pi].hash = c.ent.ID
					break
				}
			}
		}
	}
	return comps
}

// Flag derivation. These tables translate the neutral status tags and quantum
// values of the knowledge base into the finding flag vocabulary; they name no
// algorithm. They are a provisional reading: stage 07 replaces them with the
// policy profile's verdicts.
var (
	weakTags       = map[string]bool{"broken": true, "broken-collision": true, "insecure-by-design": true, "backdoored": true, "pattern-leaking": true, "non-cryptographic": true}
	deprecatedTags = map[string]bool{"deprecated": true, "withdrawn": true, "legacy": true, "prohibited-in-tls": true}
	quantumFlags   = map[string]string{"shor-vulnerable": "quantum-vulnerable", "grover-reduced": "grover-reduced", "pq-safe": "pq-safe"}
)

// modeApplies reports whether a mode of operation can describe an entity of
// the given type.
func modeApplies(entityType string) bool {
	return entityType == "block-cipher" || entityType == "composite-cipher"
}

// flagsOf derives the flags of a component from its entity and the entities
// that add facts to it.
func (ix *Index) flagsOf(c comp) []string {
	set := map[string]bool{}
	if c.ent.Type == "composite-kem" {
		pq, classical := false, false
		for _, p := range ix.kb.Parts(c.ent.ID) {
			switch ix.kb.EffectiveQuantum(p.Entity) {
			case "pq-safe":
				pq = true
			case "shor-vulnerable":
				classical = true
			}
		}
		if pq && classical {
			set["hybrid-pq"] = true
		}
	}
	for _, e := range append([]knowledge.Entity{c.ent}, c.extra...) {
		if e.Type == "mode" && !modeApplies(c.ent.Type) {
			// A mode named next to an asymmetric or non-cipher primary (the
			// "ECB" of the JCA string "RSA/ECB/PKCS1Padding") is a naming
			// convention, not a mode of operation: it adds no weakness and
			// no quantum flag.
			continue
		}
		for _, t := range e.Status {
			if weakTags[t] {
				set["weak"] = true
			}
			if deprecatedTags[t] {
				set["deprecated"] = true
			}
		}
		if f, ok := quantumFlags[ix.kb.EffectiveQuantum(e.ID)]; ok {
			set[f] = true
		}
	}
	if set["hybrid-pq"] {
		delete(set, "pq-safe")
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// primitiveOf maps an entity type (and the role it plays) to the primitive
// vocabulary of the findings schema.
func (ix *Index) primitiveOf(c comp) string {
	aead := false
	for _, e := range append([]knowledge.Entity{c.ent}, c.extra...) {
		if e.Type == "aead" {
			aead = true
		}
	}
	t := c.ent.Type
	switch t {
	case "hash", "xof":
		return "hash"
	case "mac":
		return "mac"
	case "kdf", "password-hash":
		return "kdf"
	case "rng":
		return "drbg"
	case "block-cipher", "composite-cipher":
		if aead {
			return "ae"
		}
		return "block-cipher"
	case "stream-cipher":
		return "stream-cipher"
	case "aead":
		return "ae"
	case "mode":
		return "block-cipher"
	case "signature", "composite-signature":
		return "signature"
	case "kem", "composite-kem":
		if c.role == "key-agree" {
			return "key-agreement"
		}
		return "kem"
	case "key-agreement":
		return "key-agreement"
	case "public-key", "padding":
		switch c.role {
		case "sign":
			return "signature"
		case "key-agree":
			return "key-agreement"
		}
		return "pke"
	case "protocol":
		return "protocol"
	case "library":
		return "library"
	case "key-wrap":
		return "key-wrap"
	}
	return ""
}

// toFinding converts a component to a finding at an observation's place.
func (ix *Index) toFinding(c comp) finding.Finding {
	f := finding.Finding{
		Status:     finding.StatusResolved,
		Algorithm:  c.algorithm,
		Mode:       c.mode,
		KeyBits:    c.keyBits,
		Iterations: c.iterations,
		Curve:      c.curve,
		Hash:       c.hash,
		Padding:    c.padding,
		Role:       c.role,
		Primitive:  ix.primitiveOf(c),
		Flags:      ix.flagsOf(c),
	}
	return f
}

// commonFlags are the flags every candidate has: whatever the runtime picks,
// they hold.
func commonFlags(sets [][]string) []string {
	if len(sets) == 0 {
		return nil
	}
	var out []string
	for _, f := range sets[0] {
		all := true
		for _, s := range sets[1:] {
			all = all && slices.Contains(s, f)
		}
		if all {
			out = append(out, f)
		}
	}
	return out
}

// possibleFlags describes an allowlist. The algorithm used is not known, so a
// fact of any permitted algorithm is only possible and has its own flag. The
// flag gates --fail-on, because the allowlist accepts that algorithm.
func (ix *Index) possibleFlags(allowed []string) []string {
	var out []string
	add := func(f string) {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	for _, id := range allowed {
		e, ok := ix.kb.Entity(id)
		if !ok {
			continue
		}
		for _, c := range ix.expand(e, "sign") {
			for _, f := range ix.flagsOf(c) {
				switch f {
				case "quantum-vulnerable":
					add("possible-quantum-vulnerable")
				case "weak", "deprecated":
					add("possible-weak")
				}
			}
		}
	}
	sort.Strings(out)
	return out
}
