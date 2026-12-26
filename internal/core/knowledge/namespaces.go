package knowledge

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Namespace is a cryptographic package or module prefix whose unbound calls are
// reported as unmodeled-call leads rather than silently dropped.
type Namespace struct {
	ID       string   `json:"id"`
	Language string   `json:"language"`
	Prefix   string   `json:"prefix"`
	Inert    []string `json:"inert,omitempty"`
	// ConstructorMembers marks a namespace whose members (prefix.name, one
	// level deep) are themselves constructors that name an algorithm when
	// passed as a value, such as hashlib.sha256 given to an HMAC.
	ConstructorMembers bool           `json:"constructor_members,omitempty"`
	Sources            []Source       `json:"sources"`
	ReviewBy           string         `json:"review_by"`
	Tests              NamespaceTests `json:"tests"`
}

// NamespaceTests carries positive ("unmodeled") and negative ("none") code
// snippets validating a namespace entry.
type NamespaceTests struct {
	Positive []Snippet `json:"positive"`
	Negative []Snippet `json:"negative"`
}

type namespaceFile struct {
	SchemaVersion int         `json:"schema_version"`
	Namespaces    []Namespace `json:"namespaces"`
}

func hasNamespacePrefix(sym, prefix string) bool {
	return sym == prefix || strings.HasPrefix(sym, prefix+".") || strings.HasPrefix(sym, prefix+"/")
}

func (kb *KB) addNamespaces(f namespaceFile) error {
	var errs []error
	seenID := map[string]bool{}
	seenPrefix := map[string]string{}
	for _, ns := range kb.namespaces {
		seenID[ns.ID] = true
		seenPrefix[ns.Language+"|"+ns.Prefix] = ns.ID
	}
	for _, ns := range f.Namespaces {
		who := "namespace " + ns.ID
		if ns.ID == "" {
			errs = append(errs, fmt.Errorf("namespace needs an id: %+v", ns))
			continue
		}
		if seenID[ns.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", who))
		}
		seenID[ns.ID] = true
		if !Languages[ns.Language] {
			errs = append(errs, fmt.Errorf("%s: unknown language %q", who, ns.Language))
		}
		if strings.TrimSpace(ns.Prefix) == "" || strings.ContainsAny(ns.Prefix, " \t\r\n") {
			errs = append(errs, fmt.Errorf("%s: prefix must be non-empty without whitespace, got %q", who, ns.Prefix))
		}
		pk := ns.Language + "|" + ns.Prefix
		if prev, dup := seenPrefix[pk]; dup {
			errs = append(errs, fmt.Errorf("%s: same language and prefix as %s", who, prev))
		}
		seenPrefix[pk] = ns.ID
		for _, sym := range ns.Inert {
			if strings.TrimSpace(sym) == "" {
				errs = append(errs, fmt.Errorf("%s: empty inert symbol", who))
				continue
			}
			if ns.Prefix != "" && !hasNamespacePrefix(sym, ns.Prefix) {
				errs = append(errs, fmt.Errorf("%s: inert symbol %q does not lie under prefix %q", who, sym, ns.Prefix))
			}
		}
		if len(ns.Tests.Positive) == 0 || len(ns.Tests.Negative) == 0 {
			errs = append(errs, fmt.Errorf("%s: every namespace ships at least one positive and one negative test snippet", who))
		}
		for i, s := range ns.Tests.Positive {
			if s.Code == "" {
				errs = append(errs, fmt.Errorf("%s: positive[%d]: empty code", who, i))
			}
			if s.Expect != "unmodeled" {
				errs = append(errs, fmt.Errorf("%s: positive[%d]: expect must be \"unmodeled\"", who, i))
			}
		}
		for i, s := range ns.Tests.Negative {
			if s.Code == "" {
				errs = append(errs, fmt.Errorf("%s: negative[%d]: empty code", who, i))
			}
			if s.Expect != "none" {
				errs = append(errs, fmt.Errorf("%s: negative[%d]: expect must be \"none\"", who, i))
			}
		}
		_, serrs := checkSources(who, ns.Sources)
		errs = append(errs, serrs...)
		if _, err := parseDate(ns.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
		}
		kb.namespaces = append(kb.namespaces, ns)
	}
	return errors.Join(errs...)
}

// Namespaces returns every cryptographic namespace sorted by ID.
func (kb *KB) Namespaces() []Namespace {
	out := append([]Namespace(nil), kb.namespaces...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
