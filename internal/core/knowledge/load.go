package knowledge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LockFile is the name of the lock file at the root of the data directory.
const LockFile = "LOCK.json"

var oidPattern = regexp.MustCompile(`^[0-2](\.(0|[1-9][0-9]*))+$`)

type entityFile struct {
	SchemaVersion int      `json:"schema_version"`
	Entities      []Entity `json:"entities"`
}

type relationsFile struct {
	SchemaVersion int           `json:"schema_version"`
	ComposedOf    []Composition `json:"composed_of"`
	ReplacedBy    []Replacement `json:"replaced_by"`
}

// Load reads the knowledge data from fsys, validates it and builds the
// indexes. The layout is:
//
//	entities/*.json      entities (a single entities.json at the root is also read)
//	relations.json       composed_of and replaced_by (optional)
//	policies/*.json      policy profiles (optional)
//	bindings/*.json      library bindings (optional)
//	signals.json         missing-crypto signals (optional)
//	constructions.json   fingerprints of hand-written cryptography (optional)
//	namespaces.json      cryptographic package namespaces (optional)
//	readers.json         reader lookup tables and config list rules (optional)
//	paramspecs.json      constructors that only carry parameters of another call (optional)
//
// Any inconsistency is an error: the knowledge base is data that people
// review, and a silent skip would hide a mistake. Load does not check the lock
// file (see CheckLock and Check); a data edit without re-locking still loads.
func Load(fsys fs.FS) (*KB, error) {
	kb := &KB{
		entities:     map[string]Entity{},
		byName:       map[string]string{},
		sized:        map[string]int{},
		byOID:        map[string]string{},
		scoped:       map[string]map[string]string{},
		children:     map[string][]string{},
		compositions: map[string][]Part{},
		replacements: map[string]Replacement{},
		profiles:     map[string]*Profile{},
	}
	files, err := dataFiles(fsys)
	if err != nil {
		return nil, err
	}
	kb.files = files

	var ents []Entity
	var rels []relationsFile
	var pols []policyFile
	var binds []bindingFile
	var sigs []signalFile
	var cons []constructionFile
	var nss []namespaceFile
	var rds []readersFile
	var pss []paramSpecFile
	var nls []nameLayerFile
	var errs []error
	for _, name := range files {
		switch {
		case name == "entities.json" || path.Dir(name) == "entities":
			var f entityFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			ents = append(ents, f.Entities...)
		case name == "relations.json":
			var f relationsFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			rels = append(rels, f)
		case path.Dir(name) == "policies":
			var f policyFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			pols = append(pols, f)
		case path.Dir(name) == "bindings":
			var f bindingFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			binds = append(binds, f)
		case name == "signals.json":
			var f signalFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			sigs = append(sigs, f)
		case name == "constructions.json":
			var f constructionFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			cons = append(cons, f)
		case name == "namespaces.json":
			var f namespaceFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			nss = append(nss, f)
		case name == "readers.json":
			var f readersFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			rds = append(rds, f)
		case name == "paramspecs.json":
			var f paramSpecFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			pss = append(pss, f)
		case name == "namelayer.json":
			var f nameLayerFile
			if err := decodeFile(fsys, name, &f); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := checkVersion(name, f.SchemaVersion); err != nil {
				errs = append(errs, err)
			}
			nls = append(nls, f)
		default:
			errs = append(errs, fmt.Errorf("%s: unexpected data file (known places: entities/, relations.json, policies/, bindings/, signals.json, constructions.json, namespaces.json, readers.json, paramspecs.json)", name))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if len(ents) == 0 {
		return nil, errors.New("no entities found (expected entities/*.json)")
	}

	if err := kb.addEntities(ents); err != nil {
		return nil, err
	}
	for _, r := range rels {
		if err := kb.addRelations(r); err != nil {
			return nil, err
		}
	}
	if err := kb.checkReplacementTargets(); err != nil {
		return nil, err
	}
	for _, p := range pols {
		if err := kb.addPolicies(p); err != nil {
			return nil, err
		}
	}
	for _, b := range binds {
		if err := kb.addBindings(b); err != nil {
			return nil, err
		}
	}
	for _, s := range sigs {
		if err := kb.addSignals(s); err != nil {
			return nil, err
		}
	}
	for _, c := range cons {
		if err := kb.addConstructions(c); err != nil {
			return nil, err
		}
	}
	for _, n := range nss {
		if err := kb.addNamespaces(n); err != nil {
			return nil, err
		}
	}
	for _, rd := range rds {
		if err := kb.addReaders(rd); err != nil {
			return nil, err
		}
	}
	for _, ps := range pss {
		if err := kb.addParamSpecs(ps); err != nil {
			return nil, err
		}
	}
	for _, nl := range nls {
		if err := kb.addNameLayer(nl); err != nil {
			return nil, err
		}
	}
	return kb, nil
}

// dataFiles lists every .json file under fsys except the lock file, sorted,
// with forward slashes.
func dataFiles(fsys fs.FS) ([]string, error) {
	var out []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(p, ".json") && p != LockFile {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func decodeFile(fsys fs.FS, name string, into any) error {
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if dec.More() {
		return fmt.Errorf("%s: extra data after the top-level object", name)
	}
	return nil
}

func checkVersion(name string, v int) error {
	if v != SchemaVersion {
		return fmt.Errorf("%s: schema_version is %d, this build reads %d", name, v, SchemaVersion)
	}
	return nil
}

func parseDate(s string) (time.Time, error) { return time.Parse(DateLayout, s) }

// checkSources validates the sources of a record and reports whether any
// source carries a verify flag.
func checkSources(who string, sources []Source) (verify bool, errs []error) {
	if len(sources) == 0 {
		return false, []error{fmt.Errorf("%s: needs at least one source", who)}
	}
	for _, s := range sources {
		if s.Title == "" || s.URL == "" || s.Accessed == "" {
			errs = append(errs, fmt.Errorf("%s: a source needs title, url and accessed date", who))
			continue
		}
		if _, err := parseDate(s.Accessed); err != nil {
			errs = append(errs, fmt.Errorf("%s: source %q: accessed must be YYYY-MM-DD: %v", who, s.Title, err))
		}
		if !strings.HasPrefix(s.URL, "https://") && !strings.HasPrefix(s.URL, "http://") {
			errs = append(errs, fmt.Errorf("%s: source %q: url must start with http:// or https://", who, s.Title))
		}
		if s.Verify {
			verify = true
		}
	}
	return verify, errs
}

func (kb *KB) addEntities(ents []Entity) error {
	var errs []error
	for _, e := range ents {
		if e.ID == "" || e.Type == "" {
			errs = append(errs, fmt.Errorf("entity needs an id and a type: %+v", e))
			continue
		}
		if _, dup := kb.entities[e.ID]; dup {
			errs = append(errs, fmt.Errorf("duplicate entity %q", e.ID))
			continue
		}
		if !EntityTypes[e.Type] {
			errs = append(errs, fmt.Errorf("%s: unknown type %q", e.ID, e.Type))
		}
		if e.Quantum != "" && !quantumValues[e.Quantum] {
			errs = append(errs, fmt.Errorf("%s: unknown quantum status %q", e.ID, e.Quantum))
		}
		for _, s := range e.Status {
			if !StatusTags[s] {
				errs = append(errs, fmt.Errorf("%s: unknown status tag %q", e.ID, s))
			}
		}
		for eco := range e.Names {
			if !Ecosystems[eco] {
				errs = append(errs, fmt.Errorf("%s: unknown ecosystem %q in names", e.ID, eco))
			}
		}
		for eco := range e.ScopedNames {
			if !Ecosystems[eco] {
				errs = append(errs, fmt.Errorf("%s: unknown ecosystem %q in scoped_names", e.ID, eco))
			}
		}
		for size := range e.SizedNames {
			if n, err := strconv.Atoi(size); err != nil || n <= 0 {
				errs = append(errs, fmt.Errorf("%s: sized_names key %q is not a key size", e.ID, size))
			}
		}
		if e.SecurityBits < 0 || e.OutputBits < 0 {
			errs = append(errs, fmt.Errorf("%s: negative size", e.ID))
		}
		for _, k := range e.KeyBits {
			if k <= 0 {
				errs = append(errs, fmt.Errorf("%s: key_bits must be positive", e.ID))
			}
		}
		for _, oid := range e.OIDs {
			if !oidPattern.MatchString(oid) {
				errs = append(errs, fmt.Errorf("%s: malformed OID %q", e.ID, oid))
			}
		}
		verify, serrs := checkSources(e.ID, e.Sources)
		errs = append(errs, serrs...)
		if verify {
			e.Verify = true
		}
		if _, err := parseDate(e.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be a date (YYYY-MM-DD): %v", e.ID, err))
		}
		kb.entities[e.ID] = e
		kb.order = append(kb.order, e.ID)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	for _, id := range kb.order {
		e := kb.entities[id]
		if e.Parent != "" {
			if _, ok := kb.entities[e.Parent]; !ok {
				errs = append(errs, fmt.Errorf("%s: unknown parent %q", e.ID, e.Parent))
				continue
			}
			kb.children[e.Parent] = append(kb.children[e.Parent], e.ID)
		}
		names := append([]string{e.ID}, e.Aliases...)
		for _, eco := range sortedKeys(e.Names) {
			names = append(names, e.Names[eco]...)
		}
		for _, size := range sortedKeys(e.SizedNames) {
			bits, _ := strconv.Atoi(size) // checked above
			for _, name := range e.SizedNames[size] {
				names = append(names, name)
				if prev, ok := kb.sized[Normalize(name)]; ok && prev != bits {
					errs = append(errs, fmt.Errorf("%s: %q states two key sizes", e.ID, name))
				}
				kb.sized[Normalize(name)] = bits
			}
		}
		for _, name := range names {
			key := Normalize(name)
			if key == "" {
				errs = append(errs, fmt.Errorf("%s: empty alias", e.ID))
				continue
			}
			if prev, ok := kb.byName[key]; ok && prev != e.ID {
				errs = append(errs, fmt.Errorf("alias collision %q: %s and %s", name, prev, e.ID))
				continue
			}
			kb.byName[key] = e.ID
		}
		for _, eco := range sortedKeys(e.ScopedNames) {
			for _, name := range e.ScopedNames[eco] {
				key := Normalize(name)
				if key == "" {
					errs = append(errs, fmt.Errorf("%s: empty scoped name", e.ID))
					continue
				}
				if kb.scoped[eco] == nil {
					kb.scoped[eco] = map[string]string{}
				}
				if prev, ok := kb.scoped[eco][key]; ok && prev != e.ID {
					errs = append(errs, fmt.Errorf("scoped name collision %q in %s: %s and %s", name, eco, prev, e.ID))
					continue
				}
				kb.scoped[eco][key] = e.ID
			}
		}
		for _, oid := range e.OIDs {
			if prev, ok := kb.byOID[oid]; ok && prev != e.ID {
				errs = append(errs, fmt.Errorf("OID collision %s: %s and %s", oid, prev, e.ID))
				continue
			}
			kb.byOID[oid] = e.ID
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return kb.checkNoParentCycle()
}

func (kb *KB) checkNoParentCycle() error {
	for id := range kb.entities {
		seen := map[string]bool{}
		for cur := id; cur != ""; cur = kb.entities[cur].Parent {
			if seen[cur] {
				return fmt.Errorf("parent cycle through %q", cur)
			}
			seen[cur] = true
		}
	}
	return nil
}

func (kb *KB) addRelations(r relationsFile) error {
	var errs []error
	for _, c := range r.ComposedOf {
		if _, ok := kb.entities[c.ID]; !ok {
			errs = append(errs, fmt.Errorf("composed_of: unknown entity %q", c.ID))
			continue
		}
		if _, dup := kb.compositions[c.ID]; dup {
			errs = append(errs, fmt.Errorf("composed_of: duplicate composition for %s", c.ID))
			continue
		}
		if len(c.Parts) < 2 {
			errs = append(errs, fmt.Errorf("composed_of %s: a composition needs at least two parts", c.ID))
		}
		for _, p := range c.Parts {
			if _, ok := kb.entities[p.Entity]; !ok {
				errs = append(errs, fmt.Errorf("composed_of %s: unknown part %q", c.ID, p.Entity))
			}
			if p.Entity == c.ID {
				errs = append(errs, fmt.Errorf("composed_of %s: part refers to itself", c.ID))
			}
			if !Roles[p.Role] {
				errs = append(errs, fmt.Errorf("composed_of %s: unknown role %q", c.ID, p.Role))
			}
		}
		kb.compositions[c.ID] = c.Parts
	}
	for _, rep := range r.ReplacedBy {
		if _, ok := kb.entities[rep.From]; !ok {
			errs = append(errs, fmt.Errorf("replaced_by: unknown entity %q", rep.From))
			continue
		}
		if !Roles[rep.Role] {
			errs = append(errs, fmt.Errorf("replaced_by %s: unknown role %q", rep.From, rep.Role))
			continue
		}
		if len(rep.To) == 0 {
			errs = append(errs, fmt.Errorf("replaced_by %s as %s: needs at least one replacement", rep.From, rep.Role))
		}
		for _, to := range rep.To {
			if _, ok := kb.entities[to]; !ok {
				errs = append(errs, fmt.Errorf("replaced_by %s: unknown replacement %q", rep.From, to))
			}
			if to == rep.From {
				errs = append(errs, fmt.Errorf("replaced_by %s: replaces itself", rep.From))
			}
		}
		key := rep.From + "|" + rep.Role
		if _, dup := kb.replacements[key]; dup {
			errs = append(errs, fmt.Errorf("replaced_by: duplicate rule for %s as %s", rep.From, rep.Role))
			continue
		}
		kb.replacements[key] = rep
		kb.repOrder = append(kb.repOrder, rep)
	}
	return errors.Join(errs...)
}

// checkReplacementTargets rejects advice that recommends something the data
// itself marks as broken, deprecated, withdrawn or legacy.
func (kb *KB) checkReplacementTargets() error {
	var errs []error
	for _, rep := range kb.repOrder {
		for _, to := range rep.To {
			e := kb.entities[to]
			for _, bad := range []string{"broken", "broken-collision", "deprecated", "withdrawn", "legacy", "backdoored", "prohibited-in-tls"} {
				if e.HasStatus(bad) {
					errs = append(errs, fmt.Errorf("replaced_by %s as %s: replacement %s is tagged %q", rep.From, rep.Role, to, bad))
				}
			}
		}
	}
	return errors.Join(errs...)
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
