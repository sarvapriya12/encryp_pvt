// Package knowledge loads the cryptography knowledge base: entities, their
// relations, library bindings, policy profiles and missing-crypto signals. The
// data is JSON under data/knowledge (schema in docs/KNOWLEDGE_SCHEMA.md); this
// package contains no algorithm names. It validates the data, builds in-memory
// indexes, and answers three questions: what is this name, what is it made of,
// and what replaces it for a given role. It also pins the data with a lock file.
package knowledge

import (
	"sort"
	"strings"
	"time"

	"encrypinv/internal/core/readerdata"
)

// SchemaVersion is the data schema this package reads and writes. Every data
// file carries it; a file with another value is rejected.
const SchemaVersion = 1

// DateLayout is the only date format in the data (YYYY-MM-DD).
const DateLayout = "2006-01-02"

// Roles a primitive can play in a use. Replacement advice depends on the role.
var Roles = map[string]bool{
	"encrypt": true, "decrypt": true, "sign": true, "key-agree": true, "hash": true,
	"mac": true, "kdf": true, "rng": true,
	"verify":  true, // algorithm-unknown authentication checks
	"unknown": true, // a protocol call may have several operation kinds
}

// Quantum status values.
var quantumValues = map[string]bool{
	"shor-vulnerable": true, // broken by a large quantum computer
	"grover-reduced":  true, // security margin roughly halved
	"pq-safe":         true,
	"not-applicable":  true,
}

// EntityTypes is the closed vocabulary of entity types.
var EntityTypes = map[string]bool{
	"block-cipher": true, "stream-cipher": true, "mode": true, "aead": true,
	"composite-cipher": true, "hash": true, "xof": true, "mac": true, "kdf": true,
	"password-hash": true, "rng": true, "public-key": true, "signature": true,
	"composite-signature": true, "key-agreement": true, "kem": true,
	"composite-kem": true, "key-wrap": true, "padding": true, "curve": true,
	"protocol": true, "library": true,
}

// StatusTags is the closed vocabulary of status tags on an entity. A tag is a
// neutral fact about the primitive; what to do about it is policy.
var StatusTags = map[string]bool{
	"broken":             true, // practical attack on the primitive's main goal
	"broken-collision":   true, // practical collision attacks (hashes)
	"deprecated":         true, // a primary document marks it deprecated
	"legacy":             true, // kept for old data or compatibility only
	"withdrawn":          true, // its standard was withdrawn
	"prohibited-in-tls":  true, // an RFC prohibits it in TLS
	"unauthenticated":    true, // no integrity protection (modes)
	"pattern-leaking":    true, // equal plaintext blocks give equal ciphertext
	"insecure-by-design": true, // not a cryptographic primitive (for example LCG)
	"non-cryptographic":  true, // fine for non-security use only
	"backdoored":         true, // a trapdoor is documented
	"unmaintained":       true, // library no longer maintained
	"draft":              true, // standard not final
	"caution":            true, // a primary or secondary source advises caution
	"experimental":       true,
}

// Ecosystems is the closed vocabulary of keys in Entity.Names. Every name
// listed under an ecosystem is registered as an explicit alias.
var Ecosystems = map[string]bool{
	"jca": true, "jose": true, "tls": true, "ssh": true, "openssl": true,
	"hashlib": true, "go": true, "node": true, "dotnet": true,
	"rustcrypto": true, "x509": true, "pkcs": true, "python": true, "ietf": true,
	"webcrypto": true, "cng": true, "pgcrypto-gensalt": true, "pgcrypto-cipher": true,
	"sql-oracle": true, "sql-tsql": true, "erlang": true, "other": true,
}

type Source struct {
	Title    string `json:"title"`
	URL      string `json:"url"`
	Accessed string `json:"accessed"`
	// Verify marks a fact that came from a secondary source or could not be
	// confirmed against the primary document yet.
	Verify bool `json:"verify,omitempty"`
}

type Entity struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Parent string `json:"parent,omitempty"`
	// Aliases are explicit alternative spellings. Names groups more aliases by
	// the ecosystem that uses them (JCA, OpenSSL, hashlib, JOSE, ...); both are
	// registered the same way.
	Aliases []string            `json:"aliases,omitempty"`
	Names   map[string][]string `json:"names,omitempty"`
	// ScopedNames are names that are only meaningful inside one ecosystem (for
	// example the JOSE value "none" or "dir"). They resolve with ResolveIn and
	// never with Resolve, because the bare word means nothing elsewhere.
	ScopedNames map[string][]string `json:"scoped_names,omitempty"`
	// SizedNames are names that state a key size, listed under it
	// ("256": ["aes-256-gcm"]). They resolve like any other alias and also give
	// the size: a size is never read out of a name by searching inside it.
	SizedNames   map[string][]string `json:"sized_names,omitempty"`
	OIDs         []string            `json:"oids,omitempty"`
	Quantum      string              `json:"quantum,omitempty"`
	Status       []string            `json:"status,omitempty"`
	SecurityBits int                 `json:"security_bits,omitempty"`
	KeyBits      []int               `json:"key_bits,omitempty"`
	OutputBits   int                 `json:"output_bits,omitempty"`
	Notes        string              `json:"notes,omitempty"`
	Sources      []Source            `json:"sources"`
	// Verify is true when a fact on this entity is not confirmed against a
	// primary document. It is set in the data or derived from a source flag. An
	// unverified entity is excluded from verdicts unless the caller asks.
	Verify   bool   `json:"verify,omitempty"`
	ReviewBy string `json:"review_by"`
}

// Verified reports whether every fact on the entity was read in primary form.
func (e Entity) Verified() bool { return !e.Verify }

// HasStatus reports whether the entity carries a status tag.
func (e Entity) HasStatus(tag string) bool {
	for _, s := range e.Status {
		if s == tag {
			return true
		}
	}
	return false
}

type Part struct {
	Entity string `json:"entity"`
	Role   string `json:"role"`
}

type Composition struct {
	ID    string `json:"id"`
	Parts []Part `json:"parts"`
}

type Replacement struct {
	From string   `json:"from"`
	Role string   `json:"role"`
	To   []string `json:"to"`
	// Verify marks a replacement that rests on an unconfirmed source.
	Verify bool   `json:"verify,omitempty"`
	Notes  string `json:"notes,omitempty"`
}

// KB is the loaded, validated, indexed knowledge base.
const TypeHash = "hash"

type KB struct {
	entities      map[string]Entity
	order         []string          // entity IDs in load order (files sorted, then file order)
	byName        map[string]string // normalized name or alias -> entity ID
	byOID         map[string]string
	scoped        map[string]map[string]string // ecosystem -> normalized name -> entity ID
	sized         map[string]int               // normalized name -> the key size it states
	children      map[string][]string
	compositions  map[string][]Part
	replacements  map[string]Replacement // "ID|role" -> rule
	repOrder      []Replacement
	profiles      map[string]*Profile
	profileOrder  []string
	bindings      []Binding
	signals       []Signal
	fixedForms    []FixedForm
	constructions []Construction
	namespaces    []Namespace
	readerData    readerdata.Data
	nameLayer     readerdata.NameLayer
	assetClaims   assetClaimData
	paramSpecs    []ParamSpec
	files         []string // data files that were loaded, sorted
}

// Normalize folds a name for lookup: lowercase, trimmed, with underscores and
// spaces treated as hyphens. Nothing else is removed or merged, so "SHA2-256"
// and "SHA-2256" stay different names. Every accepted spelling that differs
// beyond this (for example "SHA256") is listed as an explicit alias in the data.
// It is applied to a whole name and never used to search inside a longer string.
func Normalize(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.Map(func(r rune) rune {
		if r == '_' || r == ' ' {
			return '-'
		}
		return r
	}, name)
}

// Resolve maps a complete name or alias to an entity. A partial match is never
// accepted.
func (kb *KB) Resolve(name string) (Entity, bool) {
	id, ok := kb.byName[Normalize(name)]
	if !ok {
		return Entity{}, false
	}
	return kb.entities[id], true
}

// ResolveIn resolves a name used inside one ecosystem (jca, jose, tls, ssh,
// openssl, ...). Names that are only meaningful there (scoped names) resolve
// here and nowhere else; every other name resolves as with Resolve.
func (kb *KB) ResolveIn(ecosystem, name string) (Entity, bool) {
	if id, ok := kb.scoped[ecosystem][Normalize(name)]; ok {
		return kb.entities[id], true
	}
	return kb.Resolve(name)
}

// ResolveScoped looks a name up only among the scoped names of one ecosystem,
// with no fallback to the general names. It is for readings where the general
// names would be a guess, such as a bare C identifier.
func (kb *KB) ResolveScoped(ecosystem, name string) (Entity, bool) {
	id, ok := kb.scoped[ecosystem][Normalize(name)]
	if !ok {
		return Entity{}, false
	}
	return kb.entities[id], true
}

// NameKeyBits is the key size a whole name states, or 0.
func (kb *KB) NameKeyBits(name string) int { return kb.sized[Normalize(name)] }

// ResolveOID maps an object identifier to an entity.
func (kb *KB) ResolveOID(oid string) (Entity, bool) {
	id, ok := kb.byOID[oid]
	if !ok {
		return Entity{}, false
	}
	return kb.entities[id], true
}

// Entity returns an entity by its canonical ID.
func (kb *KB) Entity(id string) (Entity, bool) {
	e, ok := kb.entities[id]
	return e, ok
}

// Parts returns what a composite is made of, or nil for a plain entity.
func (kb *KB) Parts(id string) []Part { return kb.compositions[id] }

// Parent returns the parent ID of an entity, or "".
func (kb *KB) Parent(id string) string { return kb.entities[id].Parent }

// Ancestors lists the parents of an entity, nearest first.
func (kb *KB) Ancestors(id string) []string {
	var out []string
	for cur := kb.entities[id].Parent; cur != ""; cur = kb.entities[cur].Parent {
		out = append(out, cur)
	}
	return out
}

// Children lists the direct children of an entity in sorted order.
func (kb *KB) Children(id string) []string {
	out := append([]string(nil), kb.children[id]...)
	sort.Strings(out)
	return out
}

// EffectiveQuantum is the entity's quantum status, or the nearest ancestor's
// when the entity does not state one.
func (kb *KB) EffectiveQuantum(id string) string {
	for cur := id; cur != ""; cur = kb.entities[cur].Parent {
		if q := kb.entities[cur].Quantum; q != "" {
			return q
		}
	}
	return ""
}

// ReplacedBy returns the replacements for an entity in a role. A replacement
// declared on a parent applies to its children unless a child has its own rule.
func (kb *KB) ReplacedBy(id, role string) []string {
	if r, ok := kb.replacementRule(id, role); ok {
		return r.To
	}
	return nil
}

// ReplacementRule returns the rule that gives the replacement for an entity in
// a role (possibly declared on an ancestor, see From).
func (kb *KB) ReplacementRule(id, role string) (Replacement, bool) {
	return kb.replacementRule(id, role)
}

func (kb *KB) replacementRule(id, role string) (Replacement, bool) {
	for cur := id; cur != ""; cur = kb.entities[cur].Parent {
		if r, ok := kb.replacements[cur+"|"+role]; ok {
			return r, true
		}
	}
	return Replacement{}, false
}

// ReplacementsFor lists the replacement rule for every role that applies to an
// entity, own or inherited, in role order.
func (kb *KB) ReplacementsFor(id string) []Replacement {
	var out []Replacement
	roles := make([]string, 0, len(Roles))
	for r := range Roles {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	for _, role := range roles {
		if r, ok := kb.replacementRule(id, role); ok {
			out = append(out, r)
		}
	}
	return out
}

// Stale lists entities whose review_by date is before now.
func (kb *KB) Stale(now time.Time) []string {
	var out []string
	for id, e := range kb.entities {
		if t, err := time.Parse(DateLayout, e.ReviewBy); err == nil && t.Before(now) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// Unverified lists the entities that carry a verify flag, sorted.
func (kb *KB) Unverified() []string {
	var out []string
	for id, e := range kb.entities {
		if e.Verify {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// IDs returns every canonical entity ID in sorted order.
func (kb *KB) IDs() []string {
	ids := make([]string, 0, len(kb.entities))
	for id := range kb.entities {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Len returns the number of entities.
func (kb *KB) Len() int { return len(kb.entities) }

// Names returns every normalized name and alias that resolves to the entity,
// sorted. The canonical ID is included.
func (kb *KB) Names(id string) []string {
	var out []string
	for name, eid := range kb.byName {
		if eid == id {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Files lists the data files that were loaded, sorted, with forward slashes.
func (kb *KB) Files() []string { return append([]string(nil), kb.files...) }
