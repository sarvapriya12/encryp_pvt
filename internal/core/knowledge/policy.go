package knowledge

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

// Rule kinds in a policy profile. Facts about primitives live on entities;
// a rule is an opinion of one profile, with an effective date.
var RuleKinds = map[string]bool{
	"deprecated":        true, // still allowed, new use discouraged, plan to leave
	"disallowed":        true, // must not be used
	"legacy-use":        true, // allowed only to process existing data
	"min-key-bits":      true, // key or modulus size floor (Value)
	"min-iterations":    true, // password-derivation work factor floor (Value)
	"min-security-bits": true, // security strength floor (Value)
	"recommended":       true, // the profile points at this as the default choice
	"required":          true, // the profile requires support or use
}

// Rule statuses. An unverified rule is excluded from verdicts unless the
// caller asks for it, because its source was not read in primary form.
const (
	RuleVerified   = "verified"
	RuleUnverified = "unverified"
)

// Rule is one dated opinion of a policy profile about an entity (and, through
// parent inheritance, its children), optionally limited to a role.
type Rule struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	Role    string `json:"role,omitempty"`
	Kind    string `json:"kind"`
	Value   int    `json:"value,omitempty"`
	// Effective is the first day the rule applies (YYYY-MM-DD). "Deprecated
	// after 2030" is effective 2031-01-01; AsStated keeps the original words.
	Effective string   `json:"effective"`
	AsStated  string   `json:"as_stated,omitempty"`
	Status    string   `json:"status"`
	Notes     string   `json:"notes,omitempty"`
	Sources   []Source `json:"sources"`
	ReviewBy  string   `json:"review_by"`
}

// Verified reports whether the rule was read in primary form.
func (r Rule) Verified() bool { return r.Status == RuleVerified }

// EffectiveAt reports whether the rule applies on the given day.
func (r Rule) EffectiveAt(t time.Time) bool {
	d, err := parseDate(r.Effective)
	return err == nil && !t.Before(d)
}

// Profile is a named set of rules (for example "nist").
type Profile struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	Rules       []Rule `json:"rules"`
}

type policyFile struct {
	SchemaVersion int       `json:"schema_version"`
	Profiles      []Profile `json:"profiles"`
}

// RuleOptions selects which rules count.
type RuleOptions struct {
	// IncludeUnverified also returns rules whose status is unverified.
	IncludeUnverified bool
}

func (kb *KB) addPolicies(f policyFile) error {
	var errs []error
	seenRule := map[string]bool{}
	for _, p := range kb.profiles {
		for _, r := range p.Rules {
			seenRule[r.ID] = true
		}
	}
	for _, p := range f.Profiles {
		if p.ID == "" || p.Title == "" {
			errs = append(errs, fmt.Errorf("policy profile needs an id and a title: %+v", p))
			continue
		}
		if _, dup := kb.profiles[p.ID]; dup {
			errs = append(errs, fmt.Errorf("duplicate policy profile %q", p.ID))
			continue
		}
		for _, r := range p.Rules {
			who := p.ID + "/" + r.ID
			if r.ID == "" {
				errs = append(errs, fmt.Errorf("policy %s: rule needs an id", p.ID))
				continue
			}
			if seenRule[r.ID] {
				errs = append(errs, fmt.Errorf("duplicate policy rule id %q", r.ID))
			}
			seenRule[r.ID] = true
			if _, ok := kb.entities[r.Subject]; !ok {
				errs = append(errs, fmt.Errorf("%s: unknown subject %q", who, r.Subject))
			}
			if r.Role != "" && !Roles[r.Role] {
				errs = append(errs, fmt.Errorf("%s: unknown role %q", who, r.Role))
			}
			if !RuleKinds[r.Kind] {
				errs = append(errs, fmt.Errorf("%s: unknown rule kind %q", who, r.Kind))
			}
			if (r.Kind == "min-key-bits" || r.Kind == "min-security-bits" || r.Kind == "min-iterations") && r.Value <= 0 {
				errs = append(errs, fmt.Errorf("%s: %s needs a positive value", who, r.Kind))
			}
			if r.Kind != "min-key-bits" && r.Kind != "min-security-bits" && r.Kind != "min-iterations" && r.Value != 0 {
				errs = append(errs, fmt.Errorf("%s: value is only for min-key-bits, min-security-bits and min-iterations", who))
			}
			if _, err := parseDate(r.Effective); err != nil {
				errs = append(errs, fmt.Errorf("%s: effective must be YYYY-MM-DD: %v", who, err))
			}
			if _, err := parseDate(r.ReviewBy); err != nil {
				errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
			}
			if r.Status != RuleVerified && r.Status != RuleUnverified {
				errs = append(errs, fmt.Errorf("%s: status must be %q or %q, got %q", who, RuleVerified, RuleUnverified, r.Status))
			}
			_, serrs := checkSources(who, r.Sources)
			errs = append(errs, serrs...)
			if r.Status == RuleVerified {
				// A verified rule needs at least one source that was read in primary form.
				primary := false
				for _, s := range r.Sources {
					if !s.Verify {
						primary = true
					}
				}
				if !primary {
					errs = append(errs, fmt.Errorf("%s: a verified rule needs a source without a verify flag", who))
				}
			}
		}
		cp := p
		kb.profiles[p.ID] = &cp
		kb.profileOrder = append(kb.profileOrder, p.ID)
	}
	sort.Strings(kb.profileOrder)
	return errors.Join(errs...)
}

// Profiles lists the policy profile IDs, sorted.
func (kb *KB) Profiles() []string { return append([]string(nil), kb.profileOrder...) }

// Profile returns a policy profile by ID.
func (kb *KB) Profile(id string) (Profile, bool) {
	p, ok := kb.profiles[id]
	if !ok {
		return Profile{}, false
	}
	return *p, true
}

// Rules returns the rules of a profile, sorted by ID. Unverified rules are left
// out unless opt.IncludeUnverified is set.
func (kb *KB) Rules(profile string, opt RuleOptions) []Rule {
	p, ok := kb.profiles[profile]
	if !ok {
		return nil
	}
	var out []Rule
	for _, r := range p.Rules {
		if r.Verified() || opt.IncludeUnverified {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RulesFor returns the rules of a profile that apply to an entity in a role:
// rules whose subject is the entity or one of its ancestors, and whose role is
// empty or equal to role (an empty role argument matches every rule). A rule
// does not look at entity.Verify; callers decide what to do with an unverified
// entity (the default is to leave it out of verdicts).
func (kb *KB) RulesFor(profile, entityID, role string, opt RuleOptions) []Rule {
	subjects := map[string]bool{entityID: true}
	for _, a := range kb.Ancestors(entityID) {
		subjects[a] = true
	}
	var out []Rule
	for _, r := range kb.Rules(profile, opt) {
		if !subjects[r.Subject] {
			continue
		}
		if role != "" && r.Role != "" && r.Role != role {
			continue
		}
		out = append(out, r)
	}
	return out
}

// StaleRules lists policy rule IDs (as "profile/rule") whose review_by date is
// before now.
func (kb *KB) StaleRules(now time.Time) []string {
	var out []string
	for _, id := range kb.profileOrder {
		for _, r := range kb.profiles[id].Rules {
			if t, err := parseDate(r.ReviewBy); err == nil && t.Before(now) {
				out = append(out, id+"/"+r.ID)
			}
		}
	}
	sort.Strings(out)
	return out
}
