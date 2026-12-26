package observe

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

// Validate checks the invariants every reader must keep. It returns nil for a
// well-formed observation and a descriptive error otherwise. Readers are tested
// with it; the scanner may use it to drop and count malformed observations
// instead of trusting them.
func (o Observation) Validate() error {
	if !o.Kind.Valid() {
		return fmt.Errorf("observation: invalid kind %q", o.Kind)
	}
	if o.Lang == "" {
		return fmt.Errorf("observation %s: empty lang", o.Kind)
	}
	if err := validPath(o.File); err != nil {
		return fmt.Errorf("observation %s: %w", o.Kind, err)
	}
	if o.Line < 1 {
		return fmt.Errorf("observation %s in %s: line %d is not 1-based", o.Kind, o.File, o.Line)
	}
	if o.Col < 0 {
		return fmt.Errorf("observation %s in %s:%d: negative column", o.Kind, o.File, o.Line)
	}
	for name, s := range map[string]string{"function": o.Function, "class": o.Class, "symbol": o.Symbol, "value": o.Value, "raw": o.Raw, "via": o.Via, "group": o.Group} {
		if !utf8.ValidString(s) {
			return fmt.Errorf("observation %s in %s:%d: %s is not valid UTF-8", o.Kind, o.File, o.Line, name)
		}
	}
	if o.Kind != KindCall && o.Kind != KindPEM && o.Kind != KindDefinition && o.Kind != KindAssignment && len(o.Args) > 0 {
		return fmt.Errorf("observation %s in %s:%d: only call and pem observations carry args (besides the definition and assignment kinds)", o.Kind, o.File, o.Line)
	}
	if o.Env != nil {
		if o.Kind != KindConstant {
			return fmt.Errorf("observation %s in %s:%d: only constant observations carry env", o.Kind, o.File, o.Line)
		}
		if o.Env.Var == "" {
			return fmt.Errorf("observation %s in %s:%d: env setting missing var", o.Kind, o.File, o.Line)
		}
		for name, s := range map[string]string{"env.var": o.Env.Var, "env.default": o.Env.Default, "env.helper": o.Env.Helper} {
			if !utf8.ValidString(s) {
				return fmt.Errorf("observation %s in %s:%d: %s is not valid UTF-8", o.Kind, o.File, o.Line, name)
			}
		}
	}
	if o.Kind == KindAssignment && len(o.Args) != 1 {
		return fmt.Errorf("observation %s in %s:%d: an assignment carries exactly one argument (its right-hand side), got %d", o.Kind, o.File, o.Line, len(o.Args))
	}
	if o.MaxConfidence != "" && o.MaxConfidence != "high" && o.MaxConfidence != "medium" && o.MaxConfidence != "low" {
		return fmt.Errorf("observation %s in %s:%d: invalid max_confidence %q", o.Kind, o.File, o.Line, o.MaxConfidence)
	}
	if o.Kind != KindLiteral && o.Symbol == "" {
		return fmt.Errorf("observation %s in %s:%d: empty symbol", o.Kind, o.File, o.Line)
	}
	for i, a := range o.Args {
		if err := a.Validate(); err != nil {
			return fmt.Errorf("observation %s in %s:%d: arg %d: %w", o.Kind, o.File, o.Line, i, err)
		}
	}
	if len(o.Trace) > MaxTraceSteps {
		return fmt.Errorf("observation %s in %s:%d: trace exceeds %d steps", o.Kind, o.File, o.Line, MaxTraceSteps)
	}
	for i, step := range o.Trace {
		if !step.Valid() {
			return fmt.Errorf("observation %s in %s:%d: invalid trace step %d", o.Kind, o.File, o.Line, i)
		}
	}
	return nil
}

// Validate checks one argument.
func (a Arg) Validate() error {
	if !a.Kind.Valid() {
		return fmt.Errorf("invalid arg kind %q", a.Kind)
	}
	for name, s := range map[string]string{"value": a.Value, "name": a.Name, "resolved": a.Resolved, "provenance": a.Provenance} {
		if !utf8.ValidString(s) {
			return fmt.Errorf("arg %s is not valid UTF-8", name)
		}
	}
	if a.Kind == ArgLiteral {
		if !a.LitType.Valid() {
			return fmt.Errorf("literal arg %q has invalid lit_type %q", a.Value, a.LitType)
		}
		if a.Resolved != "" || a.Provenance != "" {
			return fmt.Errorf("literal arg %q must not carry resolved/provenance", a.Value)
		}
	} else if a.LitType != "" {
		return fmt.Errorf("%s arg %q must not carry lit_type", a.Kind, a.Value)
	}
	if a.Provenance != "" && a.Resolved == "" {
		return fmt.Errorf("arg %q has provenance without a resolved value", a.Value)
	}
	if a.Kind == ArgUnknown && a.Resolved != "" {
		return fmt.Errorf("unknown arg %q must not be resolved", a.Value)
	}
	if a.Line < 0 {
		return fmt.Errorf("arg %q has negative line %d", a.Value, a.Line)
	}
	return nil
}

func validPath(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("empty file path")
	case strings.Contains(p, "\\"):
		return fmt.Errorf("file path %q contains a backslash; use forward slashes", p)
	case strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':'):
		return fmt.Errorf("file path %q is absolute; use a repo-relative path", p)
	case path.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../"):
		return fmt.Errorf("file path %q is not a clean repo-relative path", p)
	}
	return nil
}

// Less orders observations deterministically: file, line, column, kind,
// symbol, value, raw. It is the order in which readers must return results so
// that output does not depend on map iteration or goroutine timing.
func Less(a, b Observation) bool {
	switch {
	case a.File != b.File:
		return a.File < b.File
	case a.Line != b.Line:
		return a.Line < b.Line
	case a.Col != b.Col:
		return a.Col < b.Col
	case a.Kind != b.Kind:
		return kindRank(a.Kind) < kindRank(b.Kind)
	case a.Symbol != b.Symbol:
		return a.Symbol < b.Symbol
	case a.Value != b.Value:
		return a.Value < b.Value
	}
	return a.Raw < b.Raw
}

// Sort sorts obs in place into the canonical order of Less. The sort is stable.
func Sort(obs []Observation) {
	sort.SliceStable(obs, func(i, j int) bool { return Less(obs[i], obs[j]) })
}
