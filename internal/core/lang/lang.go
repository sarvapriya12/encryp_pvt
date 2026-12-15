// Package lang holds static language facts (extensions, kinds, observation
// vocabularies, and partial-coverage reasons).
package lang

import "sort"

// File kinds, matching walk.Kind*.
const (
	KindSource   = "source"
	KindManifest = "manifest"
	KindConfig   = "config"
	KindKey      = "key"
	KindDoc      = "doc"
	KindOther    = "other"
	KindAsset    = "asset"
)

// Lang describes a known language id.
type Lang struct {
	ID       string
	Kind     string
	Exts     []string
	ObsLang  string
	Coverage string
	Imports  Imports
}

// Imports are the facts about how a language writes imports.
type Imports struct {
	// MajorSuffix: an import path may end in a major-version element ("/v2")
	// that is not the name the import binds (Go modules).
	MajorSuffix bool
	// DeclValue is the Value of an observation that declares a module instead
	// of importing a name (Rust "mod name;").
	DeclValue string
	// Implicit are the packages the language imports without saying so.
	Implicit []string
	// ModulePrefix is a scheme written before a module name that is not part
	// of it ("node:crypto" is the module "crypto").
	ModulePrefix string
	// Gated: a qualified name is trusted only when an import of the file
	// covers it (otherwise it may be a local name that merely looks the same).
	Gated bool
	// UsingOpensNamespace: an import directive makes the names below it
	// usable unqualified (C# using).
	UsingOpensNamespace bool
}

var byID, byExt, allIDs, srcIDs = build()

// build indexes the table once, at package initialisation.
func build() (map[string]Lang, map[string]string, []string, []string) {
	byID := make(map[string]Lang, len(table))
	byExt := make(map[string]string)
	allIDs := make([]string, 0, len(table))
	var srcIDs []string
	for _, l := range table {
		byID[l.ID] = l
		allIDs = append(allIDs, l.ID)
		if l.Kind == KindSource {
			srcIDs = append(srcIDs, l.ID)
		}
		for _, ext := range l.Exts {
			byExt[ext] = l.ID
		}
	}
	sort.Strings(allIDs)
	sort.Strings(srcIDs)
	return byID, byExt, allIDs, srcIDs
}

// Get returns the descriptor for id, or a Lang with only ID set if unknown.
func Get(id string) Lang {
	l, ok := byID[id]
	if !ok {
		return Lang{ID: id}
	}
	if len(l.Exts) > 0 {
		exts := make([]string, len(l.Exts))
		copy(exts, l.Exts)
		l.Exts = exts
	}
	return l
}

// ImportFacts returns the import facts of id (the zero value if unknown). It does not allocate.
func ImportFacts(id string) Imports { return byID[id].Imports }

// ByExt returns the language id for a lower-case extension (with leading dot).
func ByExt(ext string) (id string, ok bool) {
	id, ok = byExt[ext]
	return id, ok
}

// Kind returns the file kind for id, or "" if id has no classified kind.
func Kind(id string) string {
	return byID[id].Kind
}

// ManifestKind returns the language id for a lower-case manifest base name.
func ManifestKind(name string) (id string, ok bool) {
	id, ok = manifestByName[name]
	return id, ok
}

// SourceLanguages returns all source-kind language ids in sorted order.
func SourceLanguages() []string {
	out := make([]string, len(srcIDs))
	copy(out, srcIDs)
	return out
}

// IDs returns all known language ids in sorted order.
func IDs() []string {
	out := make([]string, len(allIDs))
	copy(out, allIDs)
	return out
}
