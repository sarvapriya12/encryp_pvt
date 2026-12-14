package core_test

import (
	"slices"
	"testing"
	"time"

	"encrypinv/data"
	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
)

func adviseOne(t *testing.T, f finding.Finding, opt advise.Options) finding.Finding {
	t.Helper()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	if opt.Profile == "" {
		opt.Profile = "nist"
	}
	if opt.AsOf.IsZero() {
		opt.AsOf = exportAsOf
	}
	fs := []finding.Finding{f}
	advise.Apply(kb, fs, opt)
	return fs[0]
}

func TestAdviseRSAByRole(t *testing.T) {
	t.Parallel()
	base := finding.Finding{Status: finding.StatusResolved, Algorithm: "RSA", KeyBits: 3072, Flags: []string{"quantum-vulnerable"}}
	sign, transport := base, base
	sign.Role, sign.Primitive = "sign", "signature"
	transport.Role, transport.Primitive = "encrypt", "pke"
	sign, transport = adviseOne(t, sign, advise.Options{}), adviseOne(t, transport, advise.Options{})
	if sign.Replacement == nil || transport.Replacement == nil || slices.Equal(sign.Replacement.To, transport.Replacement.To) {
		t.Fatalf("signature and key transport need different replacements: %+v / %+v", sign.Replacement, transport.Replacement)
	}
	if sign.Severity != advise.Low || transport.Severity != advise.Medium {
		t.Errorf("key establishment comes first: sign %s, transport %s", sign.Severity, transport.Severity)
	}
	for _, v := range sign.Policy {
		if v.Source == "" || v.Effective == "" || v.InForce {
			t.Errorf("a future verdict needs a source, a date and in_force=false: %+v", v)
		}
	}
	if len(sign.Policy) == 0 {
		t.Error("no dated verdict for RSA")
	}
}

func TestAdviseDatesAndKeyFloor(t *testing.T) {
	t.Parallel()
	f := finding.Finding{Status: finding.StatusResolved, Algorithm: "RSA", KeyBits: 1024, Role: "sign", Primitive: "signature", Evidence: "called", Triage: "review"}
	got := adviseOne(t, f, advise.Options{})
	if !slices.Contains(got.Flags, "weak") || got.Severity != advise.High {
		t.Errorf("RSA-1024 is below the floor: %+v", got)
	}
	f.KeyBits = 2048
	if got := adviseOne(t, f, advise.Options{}); slices.Contains(got.Flags, "weak") || slices.Contains(got.Flags, "deprecated") {
		t.Errorf("RSA-2048 today is neither weak nor deprecated: %+v", got.Flags)
	}
	later := adviseOne(t, f, advise.Options{AsOf: time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC)})
	if !slices.Contains(later.Flags, "deprecated") {
		t.Errorf("after 2030 it is deprecated: %+v", later.Flags)
	}
}

func TestAdviseUnverifiedRulesAreOptIn(t *testing.T) {
	t.Parallel()
	f := finding.Finding{Status: finding.StatusResolved, Algorithm: "MD5", Role: "hash", Primitive: "hash", Flags: []string{"weak"}}
	if got := adviseOne(t, f, advise.Options{}); len(got.Policy) != 0 {
		t.Errorf("an unverified rule applied by default: %+v", got.Policy)
	}
	if got := adviseOne(t, f, advise.Options{IncludeUnverified: true}); len(got.Policy) == 0 {
		t.Error("--include-unverified applied nothing")
	}
}

func TestAdviseLeavesUnresolvedAlone(t *testing.T) {
	t.Parallel()
	for _, status := range []string{finding.StatusUnknown, finding.StatusAmbiguous} {
		got := adviseOne(t, finding.Finding{Status: status, Algorithm: "RSA", Role: "sign"}, advise.Options{})
		if got.Severity != "" || got.Replacement != nil || len(got.Policy) != 0 {
			t.Errorf("%s finding got advice: %+v", status, got)
		}
	}
}
