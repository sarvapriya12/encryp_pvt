// Package advise turns findings into advice: the dated verdicts of a policy
// profile, a replacement for the finding's role, and a priority. It only reads
// the knowledge base; it holds no algorithm names of its own.
//
// Only resolved findings get advice. An ambiguous or unknown finding is left
// as it is, because the tool does not know what it is looking at.
package advise

import (
	"slices"
	"sort"
	"strings"
	"time"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
)

// Severities, from most to least urgent.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
	Info   = "info"
)

// Rank orders severities: 0 is the most urgent. An empty or unknown value
// ranks after Info.
func Rank(severity string) int {
	for i, s := range []string{High, Medium, Low, Info} {
		if s == severity {
			return i
		}
	}
	return 4
}

// Unconfirmed is the note on a replacement that rests on an unconfirmed source.
const Unconfirmed = "unconfirmed against a primary document"

// Options selects the policy.
type Options struct {
	Profile string    // for example "nist"
	AsOf    time.Time // rules effective on or before this day are in force
	// IncludeUnverified also applies rules and entities that are marked as not
	// confirmed against a primary document.
	IncludeUnverified bool
}

// Apply annotates the findings in place.
func Apply(kb *knowledge.KB, fs []finding.Finding, opt Options) {
	for i := range fs {
		f := &fs[i]
		if f.Status != finding.StatusResolved {
			// No verdicts or replacement for an open finding, but the flags it
			// does have still order the work.
			if len(f.Flags) > 0 && !keepAssigned(f) {
				f.Severity, f.SeverityReason = severity(f)
			}
			continue
		}
		ids := subjects(kb, f)
		verdicts(kb, f, ids, opt)
		replacement(kb, f, ids, opt)
		if keepAssigned(f) {
			continue
		}
		if f.Triage != "" {
			f.Severity, f.SeverityReason = severity(f)
		} else if f.Severity == "" {
			f.Severity, f.SeverityReason = severity(f)
		} else if f.Severity != Info && f.SeverityReason == "" {
			f.SeverityReason = "rule-assigned-severity"
		}
	}
}

// keepAssigned keeps the severity a signal rule gave, unless the finding is
// outside production use.
func keepAssigned(f *finding.Finding) bool {
	return f.SeverityReason == "rule-assigned-severity" && !demoted(f)
}

func demoted(f *finding.Finding) bool {
	return f.Triage == finding.TriageBackground || f.Context == "test" || f.Context == "vendored" || f.Evidence == "mentioned"
}

// subjects are the entities a finding is about, most specific first: its
// padding, the algorithm in its mode, and the algorithm.
func subjects(kb *knowledge.KB, f *finding.Finding) []string {
	var out []string
	add := func(name string) {
		if name == "" {
			return
		}
		e, ok := kb.Entity(name)
		if !ok {
			e, ok = kb.Resolve(name)
		}
		if ok && !slices.Contains(out, e.ID) {
			out = append(out, e.ID)
		}
	}
	add(f.Padding)
	if f.Mode != "" {
		add(f.Algorithm + "-" + f.Mode)
	}
	add(f.Algorithm)
	return out
}

// roles are the policy roles that cover a finding. Encrypting with a public key
// is how keys are transported, so key-establishment rules cover it too.
func roles(f *finding.Finding) []string {
	if f.Role == "decrypt" {
		return []string{"encrypt"}
	}
	if f.Role == "encrypt" && f.Primitive == "pke" {
		return []string{"encrypt", "key-agree"}
	}
	return []string{f.Role}
}

func verdicts(kb *knowledge.KB, f *finding.Finding, ids []string, opt Options) {
	seen := map[string]bool{}
	for _, id := range ids {
		e, ok := kb.Entity(id)
		if !ok || (e.Verify && !opt.IncludeUnverified) {
			continue
		}
		for _, role := range roles(f) {
			for _, r := range kb.RulesFor(opt.Profile, id, role, knowledge.RuleOptions{IncludeUnverified: opt.IncludeUnverified}) {
				if seen[r.ID] || !applies(r, f) {
					continue
				}
				seen[r.ID] = true
				v := finding.PolicyVerdict{
					Profile: opt.Profile, Rule: r.ID, Kind: r.Kind, Effective: r.Effective,
					InForce: r.EffectiveAt(opt.AsOf), Statement: r.AsStated,
				}
				if len(r.Sources) > 0 {
					v.Source, v.URL = r.Sources[0].Title, r.Sources[0].URL
				}
				f.Policy = append(f.Policy, v)
			}
		}
	}
	sort.Slice(f.Policy, func(i, j int) bool { return f.Policy[i].Rule < f.Policy[j].Rule })
	for _, v := range f.Policy {
		if !v.InForce {
			continue
		}
		switch v.Kind {
		case "min-key-bits", "min-iterations":
			addFlag(f, "weak")
		case "deprecated", "disallowed", "legacy-use":
			addFlag(f, "deprecated")
		}
	}
}

// applies says whether a rule is a verdict about this finding. A size floor is
// one only when the size is known and below it; recommendations are not.
func applies(r knowledge.Rule, f *finding.Finding) bool {
	switch r.Kind {
	case "deprecated", "disallowed", "legacy-use":
		return true
	case "min-key-bits":
		return f.KeyBits > 0 && f.KeyBits < r.Value
	case "min-iterations":
		return f.Iterations > 0 && f.Iterations < r.Value
	}
	return false
}

func addFlag(f *finding.Finding, flag string) {
	if !slices.Contains(f.Flags, flag) {
		f.Flags = append(slices.Clone(f.Flags), flag)
		sort.Strings(f.Flags)
	}
}

func flagged(f *finding.Finding) bool {
	return len(f.Policy) > 0 || slices.ContainsFunc(f.Flags, func(s string) bool {
		return s == "weak" || s == "deprecated" || s == "quantum-vulnerable"
	})
}

func replacement(kb *knowledge.KB, f *finding.Finding, ids []string, opt Options) {
	if f.Replacement != nil || !flagged(f) {
		return
	}
	for _, id := range ids {
		for _, role := range roles(f) {
			r, ok := kb.ReplacementRule(id, role)
			if !ok {
				continue
			}
			rep := &finding.Replacement{To: slices.Clone(r.To), Profile: opt.Profile, Note: r.Notes}
			if r.Verify {
				rep.Note = Unconfirmed
				if r.Notes != "" {
					rep.Note += "; " + r.Notes
				}
			}
			f.Replacement = rep
			return
		}
	}
}

// severity orders the work. Weak or no-longer-allowed use comes first, as does
// quantum-vulnerable key establishment: traffic recorded today can be read
// later. Quantum-vulnerable signatures and deprecations follow.
func severity(f *finding.Finding) (string, string) {
	has := func(flag string) bool { return slices.Contains(f.Flags, flag) }
	disallowed := slices.ContainsFunc(f.Policy, func(v finding.PolicyVerdict) bool {
		return v.InForce && (v.Kind == "disallowed" || v.Kind == "min-key-bits" || v.Kind == "min-iterations")
	})
	keyEstablishment := slices.Contains(roles(f), "key-agree")
	if demoted(f) {
		return Info, ""
	}
	open := f.Status != finding.StatusResolved && len(f.Flags) > 0
	if !open && f.Status != finding.StatusResolved {
		return Info, ""
	}
	if f.TriageReason == "security-purpose-function" && (f.Role == "rng" || f.Role == "hash") {
		if has("weak") || has("deprecated") {
			return Low, "security-name-hint-needs-flow-review"
		}
		return Info, ""
	}
	switch {
	case (has("weak") || disallowed) && (f.Evidence == "called" || f.Evidence == "implemented"):
		// A value read with low confidence still orders the work, below a sure one.
		if f.Confidence == "low" {
			return Medium, "unsafe-use-low-confidence"
		}
		if f.Purpose == finding.PurposeUnknown {
			return High, "unsafe-use-purpose-unknown"
		}
		return High, "supported-unsafe-security-use"
	case has("deprecated") || (has("quantum-vulnerable") && keyEstablishment):
		return Medium, "dated-policy-or-classical-key-establishment"
	case has("quantum-vulnerable"):
		return Low, "classical-signature-inventory"
	case has("insecure-config"):
		if strings.Contains(strings.ToLower(f.Detail), "optional") {
			return Low, "optional-unsafe-setting"
		}
		return Medium, "effective-unsafe-setting"
	case has("grover-reduced") || len(f.Policy) > 0 || has("missing-crypto"):
		return Low, "policy-or-protection-review"
	case has("possible-quantum-vulnerable") || has("possible-weak"):
		return Low, "allowlist-permits-classical-or-weak"
	}
	return Info, ""
}
