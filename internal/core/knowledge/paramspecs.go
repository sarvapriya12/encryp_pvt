package knowledge

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// What a parameter specification supplies to the operation it belongs to.
const (
	FillsCurve      = "curve"      // the named curve of a key-pair generator
	FillsIterations = "iterations" // the iteration count of a key derivation
)

// ParamSpec describes a constructor that only carries parameters for another
// operation of the same function (Java's PBEKeySpec holds the iteration count
// of the key derivation next to it). The scanner folds such a call into the
// operation it parameterises instead of reporting it as a finding of its own.
type ParamSpec struct {
	ID           string   `json:"id"`
	SymbolSuffix string   `json:"symbol_suffix"` // the call ends with this
	Fills        string   `json:"fills"`         // FillsCurve or FillsIterations
	IntoEntities []string `json:"into_entities,omitempty"`
	IntoRole     string   `json:"into_role,omitempty"`
	Sources      []Source `json:"sources"`
	ReviewBy     string   `json:"review_by"`
	Verify       bool     `json:"verify,omitempty"`
}

type paramSpecFile struct {
	SchemaVersion int         `json:"schema_version"`
	ParamSpecs    []ParamSpec `json:"param_specs"`
}

// Accepts reports whether an operation with this entity and role is one the
// specification may be folded into.
func (p ParamSpec) Accepts(entityID, role string) bool {
	if p.IntoRole != "" && role == p.IntoRole {
		return true
	}
	return slices.Contains(p.IntoEntities, entityID)
}

func (kb *KB) addParamSpecs(f paramSpecFile) error {
	var errs []error
	seen := map[string]bool{}
	for _, s := range kb.paramSpecs {
		seen[s.ID] = true
	}
	for _, s := range f.ParamSpecs {
		who := "param spec " + s.ID
		if strings.TrimSpace(s.ID) == "" {
			errs = append(errs, fmt.Errorf("param spec needs an id: %+v", s))
			continue
		}
		if seen[s.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", who))
		}
		seen[s.ID] = true
		if !strings.HasPrefix(s.SymbolSuffix, ".") || len(s.SymbolSuffix) < 2 {
			errs = append(errs, fmt.Errorf("%s: symbol_suffix must start with a dot and name a type", who))
		}
		if s.Fills != FillsCurve && s.Fills != FillsIterations {
			errs = append(errs, fmt.Errorf("%s: unknown fills %q", who, s.Fills))
		}
		if (len(s.IntoEntities) == 0) == (s.IntoRole == "") {
			errs = append(errs, fmt.Errorf("%s: give exactly one of into_entities and into_role", who))
		}
		if s.IntoRole != "" && !Roles[s.IntoRole] {
			errs = append(errs, fmt.Errorf("%s: unknown role %q", who, s.IntoRole))
		}
		for _, id := range s.IntoEntities {
			if _, ok := kb.Entity(id); !ok {
				errs = append(errs, fmt.Errorf("%s: unknown entity %q", who, id))
			}
		}
		_, serrs := checkSources(who, s.Sources)
		errs = append(errs, serrs...)
		if _, err := parseDate(s.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
		}
		kb.paramSpecs = append(kb.paramSpecs, s)
	}
	return errors.Join(errs...)
}

// ParamSpecs returns every parameter specification, sorted by id.
func (kb *KB) ParamSpecs() []ParamSpec {
	out := slices.Clone(kb.paramSpecs)
	slices.SortFunc(out, func(a, b ParamSpec) int { return strings.Compare(a.ID, b.ID) })
	return out
}
