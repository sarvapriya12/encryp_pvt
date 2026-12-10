package core_test

import (
	"testing"
	"time"

	"encrypinv/internal/core/knowledge"
)

// The European profiles: every rule rests on a document that was read, and each
// date starts the day after the period the document names.
func TestShippedEuropeanProfiles(t *testing.T) {
	t.Parallel()
	kb := knLoad(t)
	for _, id := range []string{"bsi", "eu", "uk"} {
		if _, ok := kb.Profile(id); !ok {
			t.Fatalf("no %s profile", id)
		}
		all := kb.Rules(id, knowledge.RuleOptions{IncludeUnverified: true})
		if n := len(kb.Rules(id, knowledge.RuleOptions{})); n == 0 || n != len(all) {
			t.Errorf("%s: %d verified of %d", id, n, len(all))
		}
		for _, r := range all {
			if len(r.Sources) == 0 || r.Sources[0].Verify || r.AsStated == "" {
				t.Errorf("%s: no read source or no quoted statement", r.ID)
			}
		}
	}
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }
	tests := []struct {
		profile, entity, role, kind string
		first                       time.Time // first day in force
	}{
		{"uk", "ECDSA", "sign", "deprecated", day(2036, 1, 1)},
		{"uk", "X25519", "key-agree", "deprecated", day(2036, 1, 1)},
		{"eu", "RSA", "sign", "deprecated", day(2031, 1, 1)},
		{"eu", "Ed25519", "sign", "disallowed", day(2036, 1, 1)},
		{"bsi", "RSA", "key-agree", "deprecated", day(2032, 1, 1)},
		{"bsi", "RSASSA-PSS", "sign", "deprecated", day(2036, 1, 1)},
		{"bsi", "DSA", "sign", "deprecated", day(2030, 1, 1)},
		{"bsi", "RSA", "sign", "min-key-bits", day(2026, 1, 1)},
		{"bsi", "SHA-1", "", "deprecated", day(2026, 1, 1)},
		{"bsi", "3DES", "encrypt", "deprecated", day(2026, 1, 1)},
		{"bsi", "Classic-McEliece", "key-agree", "deprecated", day(2026, 9, 29)},
	}
	for _, c := range tests {
		found := false
		for _, r := range kb.RulesFor(c.profile, c.entity, c.role, knowledge.RuleOptions{}) {
			if r.Kind == c.kind && r.EffectiveAt(c.first) && !r.EffectiveAt(c.first.AddDate(0, 0, -1)) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: %s as %q: no %s rule starting %s", c.profile, c.entity, c.role, c.kind, c.first.Format("2006-01-02"))
		}
	}
	// Symmetric algorithms are outside the quantum roadmaps.
	for _, p := range []string{"eu", "uk"} {
		if r := kb.RulesFor(p, "AES", "encrypt", knowledge.RuleOptions{}); len(r) != 0 {
			t.Errorf("%s has a rule for AES: %v", p, r)
		}
	}
}
