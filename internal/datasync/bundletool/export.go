package bundletool

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"encrypinv/internal/core/knowledge"
)

// TierSpec describes an explicit, hand-curated subset of the knowledge base.
type TierSpec struct {
	SchemaVersion int      `json:"schema_version"`
	Notes         []string `json:"notes,omitempty"`
	Entities      []string `json:"entities"`
	Bindings      []string `json:"bindings"`
	PolicyRules   []string `json:"policy_rules"`
	Signals       []string `json:"signals"`
	Namespaces    []string `json:"namespaces"`
	Constructions []string `json:"constructions"`
	ParamSpecs    []string `json:"param_specs"`
	Readers       bool     `json:"readers,omitempty"`
}

type rawEntityFile struct {
	SchemaVersion int               `json:"schema_version"`
	Entities      []json.RawMessage `json:"entities"`
}

type rawRelationsFile struct {
	SchemaVersion int               `json:"schema_version"`
	ComposedOf    []json.RawMessage `json:"composed_of"`
	ReplacedBy    []json.RawMessage `json:"replaced_by"`
}

type rawPolicyFile struct {
	SchemaVersion int              `json:"schema_version"`
	Profiles      []rawPolicyGroup `json:"profiles"`
}

type rawPolicyGroup struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Description string            `json:"description,omitempty"`
	Rules       []json.RawMessage `json:"rules"`
}

type rawBindingFile struct {
	SchemaVersion int               `json:"schema_version"`
	Bindings      []json.RawMessage `json:"bindings"`
}

type rawSignalFile struct {
	SchemaVersion int               `json:"schema_version"`
	HostClasses   []json.RawMessage `json:"host_classes,omitempty"`
	FixedForms    []json.RawMessage `json:"fixed_forms,omitempty"`
	Signals       []json.RawMessage `json:"signals"`
}

type rawNamespaceFile struct {
	SchemaVersion int               `json:"schema_version"`
	Namespaces    []json.RawMessage `json:"namespaces"`
}

type rawConstructionFile struct {
	SchemaVersion int               `json:"schema_version"`
	Constructions []json.RawMessage `json:"constructions"`
}

type rawParamSpecFile struct {
	SchemaVersion int               `json:"schema_version"`
	ParamSpecs    []json.RawMessage `json:"param_specs"`
}

type exportStats struct {
	entitiesTotal, entitiesKept           int
	bindingsTotal, bindingsKept           int
	rulesTotal, rulesKept                 int
	signalsTotal, signalsKept             int
	namespacesTotal, namespacesKept       int
	constructionsTotal, constructionsKept int
	paramSpecsTotal, paramSpecsKept       int
	composedTotal, composedKept           int
	replacedTotal, replacedKept           int
	filesTotal, filesKept                 int
}

func exportPublic(args []string, stdout io.Writer) error {
	fsFlags := newFlags("export-public")
	tiersPath := fsFlags.String("tiers", "", "tier specification JSON file")
	outDir := fsFlags.String("out", "", "output knowledge directory")
	dataDir := fsFlags.String("data", filepath.Join("data", "knowledge"), "source knowledge directory")
	if err := parseFlags(fsFlags, args); err != nil {
		return err
	}
	if *tiersPath == "" || *outDir == "" {
		return &usageErr{"export-public needs -tiers <file> and -out <dir>"}
	}
	spec, err := loadTierSpec(*tiersPath)
	if err != nil {
		return err
	}
	stats, err := buildPublicTree(*dataDir, *outDir, spec)
	if err != nil {
		return err
	}
	outFS := os.DirFS(*outDir)
	if _, err := knowledge.Load(outFS); err != nil {
		return fmt.Errorf("exported tree failed knowledge.Load: %w", err)
	}
	rep := knowledge.Check(outFS, knowledge.CheckOptions{})
	if !rep.OK() {
		return fmt.Errorf("exported tree failed knowledge.Check: %s", strings.Join(rep.Problems, "; "))
	}
	printExportStats(stdout, *outDir, stats)
	return nil
}

func loadTierSpec(p string) (TierSpec, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return TierSpec{}, err
	}
	var spec TierSpec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return TierSpec{}, fmt.Errorf("%s: %w", p, err)
	}
	if dec.More() {
		return TierSpec{}, fmt.Errorf("%s: trailing data after JSON object", p)
	}
	if spec.SchemaVersion != knowledge.SchemaVersion {
		return TierSpec{}, fmt.Errorf("%s: schema_version %d, want %d", p, spec.SchemaVersion, knowledge.SchemaVersion)
	}
	return spec, nil
}

type sourceKnowledge struct {
	files         []string
	entityFiles   []string
	entitiesByID  map[string]knowledge.Entity
	entityRawByID map[string]json.RawMessage
	entityFileIDs map[string][]string

	composed    []knowledge.Composition
	composedRaw []json.RawMessage
	replaced    []knowledge.Replacement
	replacedRaw []json.RawMessage

	policyFiles []string
	policies    map[string]rawPolicyGroup
	ruleByID    map[string]knowledge.Rule
	ruleRawByID map[string]json.RawMessage
	ruleFileIDs map[string][]string

	bindingFiles   []string
	bindingByID    map[string]knowledge.Binding
	bindingRawByID map[string]json.RawMessage
	bindingFileIDs map[string][]string

	hostClasses      []knowledge.HostClass
	hostClassRawByID map[string]json.RawMessage
	fixedFormsRaw    []json.RawMessage
	signalsByID      map[string]knowledge.Signal
	signalRawByID    map[string]json.RawMessage
	signalOrder      []string

	namespaceByID    map[string]knowledge.Namespace
	namespaceRawByID map[string]json.RawMessage
	namespaceOrder   []string

	constructionByID    map[string]knowledge.Construction
	constructionRawByID map[string]json.RawMessage
	constructionOrder   []string

	paramSpecByID    map[string]knowledge.ParamSpec
	paramSpecRawByID map[string]json.RawMessage
	paramSpecOrder   []string

	readersRaw []byte
}

func readSourceKnowledge(dataDir string) (*sourceKnowledge, error) {
	srcFS := os.DirFS(dataDir)
	if _, err := knowledge.Load(srcFS); err != nil {
		return nil, fmt.Errorf("source data %s invalid: %w", dataDir, err)
	}
	sk := &sourceKnowledge{
		entitiesByID:        map[string]knowledge.Entity{},
		entityRawByID:       map[string]json.RawMessage{},
		entityFileIDs:       map[string][]string{},
		policies:            map[string]rawPolicyGroup{},
		ruleByID:            map[string]knowledge.Rule{},
		ruleRawByID:         map[string]json.RawMessage{},
		ruleFileIDs:         map[string][]string{},
		bindingByID:         map[string]knowledge.Binding{},
		bindingRawByID:      map[string]json.RawMessage{},
		bindingFileIDs:      map[string][]string{},
		hostClassRawByID:    map[string]json.RawMessage{},
		signalsByID:         map[string]knowledge.Signal{},
		signalRawByID:       map[string]json.RawMessage{},
		namespaceByID:       map[string]knowledge.Namespace{},
		namespaceRawByID:    map[string]json.RawMessage{},
		constructionByID:    map[string]knowledge.Construction{},
		constructionRawByID: map[string]json.RawMessage{},
		paramSpecByID:       map[string]knowledge.ParamSpec{},
		paramSpecRawByID:    map[string]json.RawMessage{},
	}
	err := fs.WalkDir(srcFS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") || p == knowledge.LockFile {
			return err
		}
		sk.files = append(sk.files, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(sk.files)

	for _, name := range sk.files {
		raw, err := fs.ReadFile(srcFS, name)
		if err != nil {
			return nil, err
		}
		switch {
		case name == "entities.json" || path.Dir(name) == "entities":
			var f rawEntityFile
			if err := json.Unmarshal(raw, &f); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			sk.entityFiles = append(sk.entityFiles, name)
			for _, item := range f.Entities {
				var e knowledge.Entity
				if err := json.Unmarshal(item, &e); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				sk.entitiesByID[e.ID] = e
				sk.entityRawByID[e.ID] = item
				sk.entityFileIDs[name] = append(sk.entityFileIDs[name], e.ID)
			}
		case name == "relations.json":
			var f rawRelationsFile
			if err := json.Unmarshal(raw, &f); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			for _, item := range f.ComposedOf {
				var c knowledge.Composition
				if err := json.Unmarshal(item, &c); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				sk.composed = append(sk.composed, c)
				sk.composedRaw = append(sk.composedRaw, item)
			}
			for _, item := range f.ReplacedBy {
				var r knowledge.Replacement
				if err := json.Unmarshal(item, &r); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				sk.replaced = append(sk.replaced, r)
				sk.replacedRaw = append(sk.replacedRaw, item)
			}
		case path.Dir(name) == "policies":
			var f rawPolicyFile
			if err := json.Unmarshal(raw, &f); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			sk.policyFiles = append(sk.policyFiles, name)
			if len(f.Profiles) > 0 {
				pg := f.Profiles[0]
				sk.policies[name] = rawPolicyGroup{ID: pg.ID, Title: pg.Title, Description: pg.Description}
				for _, item := range pg.Rules {
					var r knowledge.Rule
					if err := json.Unmarshal(item, &r); err != nil {
						return nil, fmt.Errorf("%s: %w", name, err)
					}
					sk.ruleByID[r.ID] = r
					sk.ruleRawByID[r.ID] = item
					sk.ruleFileIDs[name] = append(sk.ruleFileIDs[name], r.ID)
				}
			}
		case path.Dir(name) == "bindings":
			var f rawBindingFile
			if err := json.Unmarshal(raw, &f); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			sk.bindingFiles = append(sk.bindingFiles, name)
			for _, item := range f.Bindings {
				var b knowledge.Binding
				if err := json.Unmarshal(item, &b); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				sk.bindingByID[b.ID] = b
				sk.bindingRawByID[b.ID] = item
				sk.bindingFileIDs[name] = append(sk.bindingFileIDs[name], b.ID)
			}
		case name == "signals.json":
			var f rawSignalFile
			if err := json.Unmarshal(raw, &f); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			for _, item := range f.HostClasses {
				var hc knowledge.HostClass
				if err := json.Unmarshal(item, &hc); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				sk.hostClasses = append(sk.hostClasses, hc)
				sk.hostClassRawByID[hc.ID] = item
			}
			sk.fixedFormsRaw = f.FixedForms
			for _, item := range f.Signals {
				var s knowledge.Signal
				if err := json.Unmarshal(item, &s); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				sk.signalsByID[s.ID] = s
				sk.signalRawByID[s.ID] = item
				sk.signalOrder = append(sk.signalOrder, s.ID)
			}
		case name == "namespaces.json":
			var f rawNamespaceFile
			if err := json.Unmarshal(raw, &f); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			for _, item := range f.Namespaces {
				var ns knowledge.Namespace
				if err := json.Unmarshal(item, &ns); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				sk.namespaceByID[ns.ID] = ns
				sk.namespaceRawByID[ns.ID] = item
				sk.namespaceOrder = append(sk.namespaceOrder, ns.ID)
			}
		case name == "constructions.json":
			var f rawConstructionFile
			if err := json.Unmarshal(raw, &f); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			for _, item := range f.Constructions {
				var c knowledge.Construction
				if err := json.Unmarshal(item, &c); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				sk.constructionByID[c.ID] = c
				sk.constructionRawByID[c.ID] = item
				sk.constructionOrder = append(sk.constructionOrder, c.ID)
			}
		case name == "paramspecs.json":
			var f rawParamSpecFile
			if err := json.Unmarshal(raw, &f); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			for _, item := range f.ParamSpecs {
				var ps knowledge.ParamSpec
				if err := json.Unmarshal(item, &ps); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				sk.paramSpecByID[ps.ID] = ps
				sk.paramSpecRawByID[ps.ID] = item
				sk.paramSpecOrder = append(sk.paramSpecOrder, ps.ID)
			}
		case name == "readers.json":
			sk.readersRaw = raw
		}
	}
	return sk, nil
}

func buildPublicTree(dataDir, outDir string, spec TierSpec) (exportStats, error) {
	sk, err := readSourceKnowledge(dataDir)
	if err != nil {
		return exportStats{}, err
	}
	if err := checkSpecIDs(sk, spec); err != nil {
		return exportStats{}, err
	}
	keptEntities := toSet(spec.Entities)
	keptBindings := toSet(spec.Bindings)
	keptRules := toSet(spec.PolicyRules)
	keptSignals := toSet(spec.Signals)
	keptNamespaces := toSet(spec.Namespaces)
	keptConstructions := toSet(spec.Constructions)
	keptParamSpecs := toSet(spec.ParamSpecs)

	// Pull in entities required by kept bindings, constructions, and param specs.
	for id := range keptBindings {
		b := sk.bindingByID[id]
		addNonEmpty(keptEntities, b.Entity)
		for _, c := range b.EntityCandidates {
			addNonEmpty(keptEntities, c)
		}
		if b.EntityFrom != nil {
			addNonEmpty(keptEntities, b.EntityFrom.Default)
			addNonEmpty(keptEntities, b.EntityFrom.Fallback)
		}
		addNonEmpty(keptEntities, b.DefaultMode)
		if b.States != nil {
			addNonEmpty(keptEntities, b.States.Mode)
			addNonEmpty(keptEntities, b.States.Hash)
		}
		for _, p := range b.Tests.Positive {
			if p.Expect != "unknown" {
				addNonEmpty(keptEntities, p.Expect)
			}
		}
	}
	for id := range keptConstructions {
		c := sk.constructionByID[id]
		addNonEmpty(keptEntities, c.Entity)
		for _, cand := range c.Candidates {
			addNonEmpty(keptEntities, cand)
		}
	}
	for id := range keptParamSpecs {
		ps := sk.paramSpecByID[id]
		for _, eid := range ps.IntoEntities {
			addNonEmpty(keptEntities, eid)
		}
	}

	// Transitive closure: parents of kept entities, parts of kept compositions,
	// and replacement targets (plus their entities) for kept "from" entities.
	compPartsByID := map[string][]string{}
	for _, c := range sk.composed {
		for _, p := range c.Parts {
			compPartsByID[c.ID] = append(compPartsByID[c.ID], p.Entity)
		}
	}
	repTargetsByFrom := map[string][]string{}
	for _, r := range sk.replaced {
		repTargetsByFrom[r.From] = append(repTargetsByFrom[r.From], r.To...)
	}
	for changed := true; changed; {
		changed = false
		for eid := range keptEntities {
			if e, ok := sk.entitiesByID[eid]; ok && e.Parent != "" && !keptEntities[e.Parent] {
				keptEntities[e.Parent] = true
				changed = true
			}
			for _, part := range compPartsByID[eid] {
				if !keptEntities[part] {
					keptEntities[part] = true
					changed = true
				}
			}
			for _, target := range repTargetsByFrom[eid] {
				if !keptEntities[target] {
					keptEntities[target] = true
					changed = true
				}
			}
		}
	}

	// Prepare clean output directory.
	if err := os.RemoveAll(outDir); err != nil {
		return exportStats{}, err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return exportStats{}, err
	}

	stats := exportStats{
		entitiesTotal:      len(sk.entitiesByID),
		entitiesKept:       len(keptEntities),
		bindingsTotal:      len(sk.bindingByID),
		bindingsKept:       len(keptBindings),
		rulesTotal:         len(sk.ruleByID),
		signalsTotal:       len(sk.signalsByID),
		namespacesTotal:    len(sk.namespaceByID),
		constructionsTotal: len(sk.constructionByID),
		paramSpecsTotal:    len(sk.paramSpecByID),
		composedTotal:      len(sk.composed),
		replacedTotal:      len(sk.replaced),
		filesTotal:         len(sk.files),
	}

	// Write entities/*.json.
	for _, name := range sk.entityFiles {
		var items []json.RawMessage
		for _, id := range sk.entityFileIDs[name] {
			if keptEntities[id] {
				items = append(items, sk.entityRawByID[id])
			}
		}
		if len(items) == 0 {
			continue
		}
		if err := writeJSONFile(filepath.Join(outDir, filepath.FromSlash(name)), rawEntityFile{
			SchemaVersion: knowledge.SchemaVersion,
			Entities:      items,
		}); err != nil {
			return exportStats{}, err
		}
		stats.filesKept++
	}

	// Write relations.json (keep compositions whose id and parts are kept, and
	// replacements whose from and targets are kept).
	var keptComposed []json.RawMessage
	for i, c := range sk.composed {
		if !keptEntities[c.ID] {
			continue
		}
		allParts := true
		for _, p := range c.Parts {
			if !keptEntities[p.Entity] {
				allParts = false
				break
			}
		}
		if allParts {
			keptComposed = append(keptComposed, sk.composedRaw[i])
		}
	}
	var keptReplaced []json.RawMessage
	for i, r := range sk.replaced {
		if !keptEntities[r.From] {
			continue
		}
		allTargets := true
		for _, to := range r.To {
			if !keptEntities[to] {
				allTargets = false
				break
			}
		}
		if allTargets {
			keptReplaced = append(keptReplaced, sk.replacedRaw[i])
		}
	}
	if keptComposed == nil {
		keptComposed = []json.RawMessage{}
	}
	if keptReplaced == nil {
		keptReplaced = []json.RawMessage{}
	}
	stats.composedKept = len(keptComposed)
	stats.replacedKept = len(keptReplaced)
	if len(keptComposed) > 0 || len(keptReplaced) > 0 {
		if err := writeJSONFile(filepath.Join(outDir, "relations.json"), rawRelationsFile{
			SchemaVersion: knowledge.SchemaVersion,
			ComposedOf:    keptComposed,
			ReplacedBy:    keptReplaced,
		}); err != nil {
			return exportStats{}, err
		}
		stats.filesKept++
	}

	// Write policies/*.json (only profiles with at least one kept rule whose subject is kept).
	for _, name := range sk.policyFiles {
		var items []json.RawMessage
		for _, id := range sk.ruleFileIDs[name] {
			if keptRules[id] && keptEntities[sk.ruleByID[id].Subject] {
				items = append(items, sk.ruleRawByID[id])
			}
		}
		if len(items) == 0 {
			continue
		}
		stats.rulesKept += len(items)
		pg := sk.policies[name]
		pg.Rules = items
		if err := writeJSONFile(filepath.Join(outDir, filepath.FromSlash(name)), rawPolicyFile{
			SchemaVersion: knowledge.SchemaVersion,
			Profiles:      []rawPolicyGroup{pg},
		}); err != nil {
			return exportStats{}, err
		}
		stats.filesKept++
	}

	// Write bindings/*.json.
	for _, name := range sk.bindingFiles {
		var items []json.RawMessage
		for _, id := range sk.bindingFileIDs[name] {
			if keptBindings[id] {
				items = append(items, sk.bindingRawByID[id])
			}
		}
		if len(items) == 0 {
			continue
		}
		if err := writeJSONFile(filepath.Join(outDir, filepath.FromSlash(name)), rawBindingFile{
			SchemaVersion: knowledge.SchemaVersion,
			Bindings:      items,
		}); err != nil {
			return exportStats{}, err
		}
		stats.filesKept++
	}

	// Write signals.json (with needed host_classes and fixed_forms).
	var sigItems []json.RawMessage
	neededHosts := map[string]bool{}
	needFixedForms := false
	for _, id := range sk.signalOrder {
		if !keptSignals[id] {
			continue
		}
		sigItems = append(sigItems, sk.signalRawByID[id])
		s := sk.signalsByID[id]
		for _, p := range s.Patterns {
			for _, h := range p.ExcludeHosts {
				neededHosts[h] = true
			}
			for _, a := range p.Args {
				if a.Fixed {
					needFixedForms = true
				}
			}
		}
	}
	stats.signalsKept = len(sigItems)
	if len(sigItems) > 0 {
		var hcItems []json.RawMessage
		for _, hc := range sk.hostClasses {
			if neededHosts[hc.ID] {
				hcItems = append(hcItems, sk.hostClassRawByID[hc.ID])
			}
		}
		var ffItems []json.RawMessage
		if needFixedForms {
			ffItems = sk.fixedFormsRaw
		}
		if err := writeJSONFile(filepath.Join(outDir, "signals.json"), rawSignalFile{
			SchemaVersion: knowledge.SchemaVersion,
			HostClasses:   hcItems,
			FixedForms:    ffItems,
			Signals:       sigItems,
		}); err != nil {
			return exportStats{}, err
		}
		stats.filesKept++
	}

	// Write namespaces.json.
	var nsItems []json.RawMessage
	for _, id := range sk.namespaceOrder {
		if keptNamespaces[id] {
			nsItems = append(nsItems, sk.namespaceRawByID[id])
		}
	}
	stats.namespacesKept = len(nsItems)
	if len(nsItems) > 0 {
		if err := writeJSONFile(filepath.Join(outDir, "namespaces.json"), rawNamespaceFile{
			SchemaVersion: knowledge.SchemaVersion,
			Namespaces:    nsItems,
		}); err != nil {
			return exportStats{}, err
		}
		stats.filesKept++
	}

	// Write constructions.json.
	var conItems []json.RawMessage
	for _, id := range sk.constructionOrder {
		if keptConstructions[id] {
			conItems = append(conItems, sk.constructionRawByID[id])
		}
	}
	stats.constructionsKept = len(conItems)
	if len(conItems) > 0 {
		if err := writeJSONFile(filepath.Join(outDir, "constructions.json"), rawConstructionFile{
			SchemaVersion: knowledge.SchemaVersion,
			Constructions: conItems,
		}); err != nil {
			return exportStats{}, err
		}
		stats.filesKept++
	}

	// Write paramspecs.json.
	var psItems []json.RawMessage
	for _, id := range sk.paramSpecOrder {
		if keptParamSpecs[id] {
			psItems = append(psItems, sk.paramSpecRawByID[id])
		}
	}
	stats.paramSpecsKept = len(psItems)
	if len(psItems) > 0 {
		if err := writeJSONFile(filepath.Join(outDir, "paramspecs.json"), rawParamSpecFile{
			SchemaVersion: knowledge.SchemaVersion,
			ParamSpecs:    psItems,
		}); err != nil {
			return exportStats{}, err
		}
		stats.filesKept++
	}

	// Write readers.json if requested.
	if spec.Readers && len(sk.readersRaw) > 0 {
		normalized := bytes.ReplaceAll(sk.readersRaw, []byte("\r\n"), []byte("\n"))
		if err := os.WriteFile(filepath.Join(outDir, "readers.json"), normalized, 0o644); err != nil {
			return exportStats{}, err
		}
		stats.filesKept++
	}

	// Build and write LOCK.json.
	lock, err := knowledge.BuildLock(os.DirFS(outDir))
	if err != nil {
		return exportStats{}, err
	}
	if err := os.WriteFile(filepath.Join(outDir, knowledge.LockFile), lock.Encode(), 0o644); err != nil {
		return exportStats{}, err
	}
	return stats, nil
}

func checkSpecIDs(sk *sourceKnowledge, spec TierSpec) error {
	var errs []error
	check := func(kind string, ids []string, exists func(string) bool) {
		for _, id := range ids {
			if !exists(id) {
				errs = append(errs, fmt.Errorf("unknown %s id %q in tier spec", kind, id))
			}
		}
	}
	check("entity", spec.Entities, func(id string) bool { _, ok := sk.entitiesByID[id]; return ok })
	check("binding", spec.Bindings, func(id string) bool { _, ok := sk.bindingByID[id]; return ok })
	check("policy_rule", spec.PolicyRules, func(id string) bool { _, ok := sk.ruleByID[id]; return ok })
	check("signal", spec.Signals, func(id string) bool { _, ok := sk.signalsByID[id]; return ok })
	check("namespace", spec.Namespaces, func(id string) bool { _, ok := sk.namespaceByID[id]; return ok })
	check("construction", spec.Constructions, func(id string) bool { _, ok := sk.constructionByID[id]; return ok })
	check("param_spec", spec.ParamSpecs, func(id string) bool { _, ok := sk.paramSpecByID[id]; return ok })
	return errors.Join(errs...)
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

func addNonEmpty(m map[string]bool, id string) {
	if id != "" {
		m[id] = true
	}
}

func writeJSONFile(dest string, v any) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	return os.WriteFile(dest, buf.Bytes(), 0o644)
}

func pct(part, total int) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(part) / float64(total)
}

func printExportStats(w io.Writer, outDir string, s exportStats) {
	fmt.Fprintf(w, "exported public tier to %s\n", filepath.ToSlash(outDir))
	fmt.Fprintf(w, "  entities:      %4d / %4d (%5.1f%%)\n", s.entitiesKept, s.entitiesTotal, pct(s.entitiesKept, s.entitiesTotal))
	fmt.Fprintf(w, "  bindings:      %4d / %4d (%5.1f%%)\n", s.bindingsKept, s.bindingsTotal, pct(s.bindingsKept, s.bindingsTotal))
	fmt.Fprintf(w, "  policy_rules:  %4d / %4d (%5.1f%%)\n", s.rulesKept, s.rulesTotal, pct(s.rulesKept, s.rulesTotal))
	fmt.Fprintf(w, "  signals:       %4d / %4d (%5.1f%%)\n", s.signalsKept, s.signalsTotal, pct(s.signalsKept, s.signalsTotal))
	fmt.Fprintf(w, "  namespaces:    %4d / %4d (%5.1f%%)\n", s.namespacesKept, s.namespacesTotal, pct(s.namespacesKept, s.namespacesTotal))
	fmt.Fprintf(w, "  constructions: %4d / %4d (%5.1f%%)\n", s.constructionsKept, s.constructionsTotal, pct(s.constructionsKept, s.constructionsTotal))
	fmt.Fprintf(w, "  param_specs:   %4d / %4d (%5.1f%%)\n", s.paramSpecsKept, s.paramSpecsTotal, pct(s.paramSpecsKept, s.paramSpecsTotal))
	fmt.Fprintf(w, "  composed_of:   %4d / %4d (%5.1f%%)\n", s.composedKept, s.composedTotal, pct(s.composedKept, s.composedTotal))
	fmt.Fprintf(w, "  replaced_by:   %4d / %4d (%5.1f%%)\n", s.replacedKept, s.replacedTotal, pct(s.replacedKept, s.replacedTotal))
	fmt.Fprintf(w, "  files:         %4d / %4d (%5.1f%%)\n", s.filesKept, s.filesTotal, pct(s.filesKept, s.filesTotal))
}
