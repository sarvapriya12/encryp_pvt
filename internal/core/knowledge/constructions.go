package knowledge

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
)

// Construction is a fingerprint of hand-written cryptography: something code
// contains when it implements an algorithm itself instead of calling a library.
// It nominates; it never says the code computes the algorithm correctly.
// Exactly one of Values, Sequence, Strings, Rotations, XorPair, Line and Loop
// says what to look for.
type Construction struct {
	ID         string   `json:"id"`
	Entity     string   `json:"entity,omitempty"`
	Candidates []string `json:"entity_candidates,omitempty"` // a fingerprint two algorithms share
	Role       string   `json:"role,omitempty"`
	Languages  []string `json:"languages,omitempty"` // empty: every code language

	Values []string `json:"values,omitempty"` // published constants; Min of them must appear
	Min    int      `json:"min,omitempty"`
	Unless []string `json:"unless,omitempty"` // with values: any of these means it is something else
	// Scalar: a value counts only on its own, not as an entry of a list, for
	// constants small enough to turn up in any table.
	Scalar    bool              `json:"scalar,omitempty"`
	Sequence  []string          `json:"sequence,omitempty"`  // consecutive entries of a table
	Strings   []string          `json:"strings,omitempty"`   // a whole string literal
	Rotations []int             `json:"rotations,omitempty"` // 32-bit rotation distances used together in one function
	XorPair   []string          `json:"xor_pair,omitempty"`  // constants that are each XORed in one function
	Line      *ConstructionLine `json:"line,omitempty"`
	Loop      *ConstructionLoop `json:"loop,omitempty"`

	Detail   string   `json:"detail"`
	Notes    string   `json:"notes,omitempty"`
	Sources  []Source `json:"sources"`
	ReviewBy string   `json:"review_by"`
}

// ConstructionLine matches one line of code (comments and string contents
// removed).
type ConstructionLine struct {
	Regex string `json:"regex"`
	// Same lists named groups that must have captured the same text.
	Same []string `json:"same,omitempty"`
	// Name is a named group whose text must match NameRegex and not NotName.
	Name      string `json:"name,omitempty"`
	NameRegex string `json:"name_regex,omitempty"`
	NotName   string `json:"not_name_regex,omitempty"`
	// NeedsXor: the enclosing function must also XOR something.
	NeedsXor bool `json:"needs_xor,omitempty"`
}

// ConstructionLoop matches a raw block cipher call inside a loop that XORs
// nothing, which is the electronic codebook mode built by hand.
type ConstructionLoop struct {
	// Constructor, when set, has a group "var"; the call's group "var" must
	// name a variable it captured somewhere in the file.
	Constructor string `json:"constructor,omitempty"`
	Call        string `json:"call"`
}

// CodeLanguages are the languages a construction may apply to.
var CodeLanguages = []string{"c", "cpp", "csharp", "go", "java", "javascript", "python", "rust", "typescript"}

type constructionFile struct {
	SchemaVersion int            `json:"schema_version"`
	Constructions []Construction `json:"constructions"`
}

// Constructions returns the hand-written cryptography fingerprints in data order.
func (kb *KB) Constructions() []Construction { return slices.Clone(kb.constructions) }

func (kb *KB) addConstructions(f constructionFile) error {
	var errs []error
	seen := map[string]bool{}
	for _, c := range kb.constructions {
		seen[c.ID] = true
	}
	for _, c := range f.Constructions {
		who := "construction " + c.ID
		bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(who+": "+format, a...)) }
		if c.ID == "" || seen[c.ID] {
			bad("id is missing or used twice")
		}
		seen[c.ID] = true
		switch {
		case (c.Entity == "") == (len(c.Candidates) == 0):
			bad("needs exactly one of entity and entity_candidates")
		case len(c.Candidates) == 1:
			bad("entity_candidates needs at least two")
		}
		for _, id := range append(slices.Clone(c.Candidates), c.Entity) {
			if _, ok := kb.entities[id]; id != "" && !ok {
				bad("unknown entity %q", id)
			}
		}
		for _, l := range c.Languages {
			if !slices.Contains(CodeLanguages, l) {
				bad("unknown code language %q", l)
			}
		}
		matchers := 0
		for _, set := range []bool{len(c.Values) > 0, len(c.Sequence) > 0, len(c.Strings) > 0, len(c.Rotations) > 0, len(c.XorPair) > 0, c.Line != nil, c.Loop != nil} {
			if set {
				matchers++
			}
		}
		if matchers != 1 {
			bad("needs exactly one matcher, has %d", matchers)
		}
		for _, v := range slices.Concat(c.Values, c.Unless, c.Sequence, c.XorPair) {
			if _, err := strconv.ParseUint(v, 0, 64); err != nil {
				bad("bad number %q", v)
			}
		}
		if len(c.Values) > 0 && (c.Min < 2 || c.Min > len(c.Values)) {
			bad("min must be between 2 and the number of values")
		}
		if len(c.Values) == 0 && (c.Min != 0 || len(c.Unless) != 0 || c.Scalar) {
			bad("min, unless and scalar need values")
		}
		if len(c.Sequence) > 0 && len(c.Sequence) < 6 {
			bad("a sequence shorter than 6 is not distinctive")
		}
		if len(c.Rotations) > 0 && len(c.Rotations) < 3 {
			bad("rotations needs at least 3 distances")
		}
		if len(c.XorPair) == 1 {
			bad("xor_pair needs two constants")
		}
		check := func(what, re string, groups ...string) {
			x, err := regexp.Compile(re)
			if err != nil {
				bad("%s: %v", what, err)
				return
			}
			for _, g := range groups {
				if g != "" && x.SubexpIndex(g) < 0 {
					bad("%s: no group %q", what, g)
				}
			}
		}
		if l := c.Line; l != nil {
			if l.Regex == "" {
				bad("line needs a regex")
			}
			check("line.regex", l.Regex, append(slices.Clone(l.Same), l.Name)...)
			check("line.name_regex", l.NameRegex)
			check("line.not_name_regex", l.NotName)
			if len(l.Same) == 1 {
				bad("line.same needs two groups")
			}
		}
		if l := c.Loop; l != nil {
			if l.Call == "" {
				bad("loop needs a call")
			}
			v := ""
			if l.Constructor != "" {
				v = "var"
				check("loop.constructor", l.Constructor, v)
			}
			check("loop.call", l.Call, v)
		}
		if c.Detail == "" {
			bad("needs a detail")
		}
		if _, err := parseDate(c.ReviewBy); err != nil {
			bad("bad review_by %q", c.ReviewBy)
		}
		_, serrs := checkSources(who, c.Sources)
		errs = append(errs, serrs...)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	kb.constructions = append(kb.constructions, f.Constructions...)
	return nil
}
