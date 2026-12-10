package core_test

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"encrypinv/internal/core/knowledge"
)

func knPolicyFS(profile string) fstest.MapFS {
	fsys := knFS(knEnt("A", "hash", "")+","+knEnt("A-1", "hash", `"parent":"A"`)+","+knEnt("B", "hash", ""), "")
	fsys["policies/p.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,"profiles":[` + profile + `]}`)}
	return fsys
}

func knRule(id, extra string) string {
	return `{"id":"` + id + `","subject":"A","kind":"deprecated","effective":"2031-01-01","status":"verified","sources":[` + knSrc + `],"review_by":"2027-01-01"` + extra + `}`
}

func knProfile(rules ...string) string {
	return `{"id":"p","title":"Test","rules":[` + strings.Join(rules, ",") + `]}`
}

func TestPolicyValidation(t *testing.T) {
	good := knPolicyFS(knProfile(knRule("r1", "")))
	if _, err := knowledge.Load(good); err != nil {
		t.Fatalf("good policy: %v", err)
	}
	mut := func(old, new string) fstest.MapFS {
		return knPolicyFS(knProfile(strings.Replace(knRule("r1", ""), old, new, 1)))
	}
	bad := map[string]fstest.MapFS{
		"unknown subject":                 mut(`"subject":"A"`, `"subject":"Z"`),
		"unknown kind":                    mut(`"kind":"deprecated"`, `"kind":"frowned-upon"`),
		"bad date":                        mut(`2031-01-01`, `soon`),
		"bad status":                      mut(`"status":"verified"`, `"status":"probably"`),
		"no sources":                      mut(`"sources":[`+knSrc+`]`, `"sources":[]`),
		"bad review":                      mut(`"review_by":"2027-01-01"`, `"review_by":""`),
		"unknown role":                    knPolicyFS(knProfile(knRule("r1", `,"role":"cook"`))),
		"value on deprecated":             knPolicyFS(knProfile(knRule("r1", `,"value":5`))),
		"min without value":               knPolicyFS(knProfile(strings.Replace(knRule("r1", ""), "deprecated", "min-key-bits", 1))),
		"duplicate rule id":               knPolicyFS(knProfile(knRule("r1", ""), knRule("r1", ""))),
		"verified without primary source": mut(knSrc, `{"title":"s","url":"https://x","accessed":"2026-01-01","verify":true}`),
		"no id":                           knPolicyFS(knProfile(strings.Replace(knRule("", ""), `"id":""`, `"id":""`, 1))),
		"profile no title":                knPolicyFS(`{"id":"p","rules":[]}`),
		"duplicate profile":               knPolicyFS(knProfile(knRule("r1", "")) + "," + knProfile(knRule("r2", ""))),
		"unknown field":                   knPolicyFS(knProfile(knRule("r1", `,"surprise":1`))),
	}
	for name, fsys := range bad {
		if _, err := knowledge.Load(fsys); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// An unverified rule may rest on an unconfirmed source.
	unv := strings.Replace(strings.Replace(knRule("r1", ""), `"status":"verified"`, `"status":"unverified"`, 1), knSrc, `{"title":"s","url":"https://x","accessed":"2026-01-01","verify":true}`, 1)
	if _, err := knowledge.Load(knPolicyFS(knProfile(unv))); err != nil {
		t.Errorf("unverified rule with unconfirmed source: %v", err)
	}
}

// Unverified rules are excluded from verdicts unless the caller includes them.
func TestUnverifiedRulesExcludedByDefault(t *testing.T) {
	unv := strings.Replace(strings.Replace(knRule("shaky", ""), `"status":"verified"`, `"status":"unverified"`, 1), knSrc, `{"title":"s","url":"https://x","accessed":"2026-01-01","verify":true}`, 1)
	kb, err := knowledge.Load(knPolicyFS(knProfile(knRule("solid", ""), unv)))
	if err != nil {
		t.Fatal(err)
	}
	if got := kb.Rules("p", knowledge.RuleOptions{}); len(got) != 1 || got[0].ID != "solid" {
		t.Errorf("default rules = %+v", got)
	}
	if got := kb.Rules("p", knowledge.RuleOptions{IncludeUnverified: true}); len(got) != 2 {
		t.Errorf("with unverified = %+v", got)
	}
	if kb.Rules("nope", knowledge.RuleOptions{}) != nil {
		t.Error("unknown profile has no rules")
	}
	if got := kb.RulesFor("p", "A", "", knowledge.RuleOptions{IncludeUnverified: true}); len(got) != 2 {
		t.Errorf("RulesFor = %+v", got)
	}
}

// A rule on a parent applies to the children; a role-limited rule applies only to that role.
func TestRulesForInheritsAndFiltersByRole(t *testing.T) {
	kb, err := knowledge.Load(knPolicyFS(knProfile(knRule("all", ""), knRule("signing", `,"role":"sign"`), knRule("hashing", `,"role":"hash"`))))
	if err != nil {
		t.Fatal(err)
	}
	ids := func(rs []knowledge.Rule) string {
		var out []string
		for _, r := range rs {
			out = append(out, r.ID)
		}
		return strings.Join(out, ",")
	}
	if got := ids(kb.RulesFor("p", "A-1", "sign", knowledge.RuleOptions{})); got != "all,signing" {
		t.Errorf("A-1 as sign = %q", got)
	}
	if got := ids(kb.RulesFor("p", "A-1", "", knowledge.RuleOptions{})); got != "all,hashing,signing" {
		t.Errorf("A-1 any role = %q", got)
	}
	if got := ids(kb.RulesFor("p", "B", "sign", knowledge.RuleOptions{})); got != "" {
		t.Errorf("B has no rules, got %q", got)
	}
}

func TestRuleEffectiveDates(t *testing.T) {
	kb, err := knowledge.Load(knPolicyFS(knProfile(knRule("r", ""))))
	if err != nil {
		t.Fatal(err)
	}
	r := kb.Rules("p", knowledge.RuleOptions{})[0]
	if r.EffectiveAt(time.Date(2030, 12, 31, 0, 0, 0, 0, time.UTC)) {
		t.Error("not effective the day before")
	}
	if !r.EffectiveAt(time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("effective on the day")
	}
}

// The shipped NIST profile: dates, primary sources, no unread source on a verified rule.
func TestShippedNISTProfile(t *testing.T) {
	kb := knLoad(t)
	if _, ok := kb.Profile("nist"); !ok {
		t.Fatal("no nist profile")
	}
	all := kb.Rules("nist", knowledge.RuleOptions{IncludeUnverified: true})
	verified := kb.Rules("nist", knowledge.RuleOptions{})
	if len(all) <= len(verified) || len(verified) < 20 {
		t.Fatalf("rules: %d verified of %d", len(verified), len(all))
	}
	for _, r := range verified {
		primary := false
		for _, s := range r.Sources {
			if !s.Verify {
				primary = true
			}
		}
		if !primary {
			t.Errorf("%s: verified without a primary source", r.ID)
		}
	}
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }
	has := func(entity, role, kind string, at time.Time, wantEffective bool) {
		t.Helper()
		for _, r := range kb.RulesFor("nist", entity, role, knowledge.RuleOptions{}) {
			if r.Kind == kind && r.EffectiveAt(at) == wantEffective {
				return
			}
		}
		t.Errorf("%s as %q: want a %s rule with effective=%v on %v", entity, role, kind, wantEffective, at.Format("2006-01-02"))
	}
	// IR 8547: quantum-vulnerable public-key crypto deprecated after 2030, disallowed after 2035.
	has("ECDSA", "sign", "deprecated", day(2030, 12, 31), false)
	has("ECDSA", "sign", "deprecated", day(2031, 1, 1), true)
	has("ECDSA", "sign", "disallowed", day(2035, 12, 31), false)
	has("ECDSA", "sign", "disallowed", day(2036, 1, 1), true)
	has("Ed25519", "sign", "deprecated", day(2031, 1, 1), true) // inherited from EdDSA
	has("RSASSA-PSS", "sign", "disallowed", day(2036, 1, 1), true)
	has("RSA", "key-agree", "deprecated", day(2031, 1, 1), true)
	has("DH-group14", "key-agree", "deprecated", day(2031, 1, 1), true)
	has("X25519", "key-agree", "deprecated", day(2031, 1, 1), true)
	has("SHA-1", "", "disallowed", day(2031, 1, 1), true)
	has("3DES", "encrypt", "disallowed", day(2024, 1, 1), true)
	has("3DES", "encrypt", "disallowed", day(2023, 12, 31), false)
	has("RSA", "sign", "min-key-bits", day(2020, 1, 1), true)
	has("TLS-1.3", "", "required", day(2024, 1, 1), true)
	for _, r := range kb.RulesFor("nist", "RSA", "sign", knowledge.RuleOptions{}) {
		if r.Kind == "min-key-bits" && r.Value != 2048 {
			t.Errorf("RSA floor = %d", r.Value)
		}
	}
	// Rules that were not read in primary form are the unverified ones.
	unv := map[string]bool{}
	for _, r := range all {
		if !r.Verified() {
			unv[r.ID] = true
		}
	}
	for _, id := range []string{"nist-des-disallowed", "nist-md5-not-approved"} {
		if !unv[id] {
			t.Errorf("%s should be unverified", id)
		}
	}
}
