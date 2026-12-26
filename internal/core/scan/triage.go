package scan

import (
	"slices"
	"strings"
	"unicode"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
)

// classifyFinding keeps inventory and review priority separate. The scanner
// does not infer a security use from a primitive name alone.
// configured says the finding comes from a setting in a config file, where the
// file states the purpose: a hash there is part of a selected algorithm.
func classifyFinding(f *finding.Finding, destination, securityCaller, configured bool) {
	if f.Severity != "" && f.Severity != "info" && f.SeverityReason == "" {
		f.SeverityReason = "rule-assigned-severity"
	}
	if f.Kind == "" {
		f.Kind = finding.KindOperation
	}
	if f.IsSignal() {
		f.Kind = finding.KindControl
	}
	switch {
	case f.Context == "test" || f.Context == "vendored":
		f.Triage, f.TriageReason = finding.TriageBackground, "non-production-context"
	case f.Evidence == "mentioned":
		reason := "mention-only"
		if f.TriageReason == "mention-weak-position" {
			reason = f.TriageReason
		}
		f.Triage, f.TriageReason = finding.TriageBackground, reason
	case f.Triage == finding.TriageBackground:
		if f.TriageReason == "" {
			f.TriageReason = "inventory-only"
		}
	case configured && (f.Role == "hash" || f.Role == "digest"):
		f.Triage, f.TriageReason = finding.TriageReview, "configured-algorithm"
	case f.Role == "rng":
		if f.Kind == finding.KindControl {
			f.Triage, f.TriageReason = finding.TriageReview, "protocol-secret-generation"
			break
		}
		if destination {
			f.Triage, f.TriageReason = finding.TriageReview, "security-destination"
			break
		}
		// The name of a generator does not establish that its output protects a
		// secret. Only a clear security destination promotes it to Review.
		if securityPurpose(f.Function) {
			f.Triage, f.TriageReason = finding.TriageReview, "security-purpose-function"
		} else {
			f.Triage, f.TriageReason = finding.TriageBackground, "random-purpose-unresolved"
			f.Purpose = finding.PurposeUnknown
		}
	case (f.Role == "hash" || f.Role == "digest") && brokenFlags(f.Flags) && !securityPurpose(f.Function) && !securityCaller:
		// An unknown purpose does not make a broken digest safe, so it stays in
		// Review and gates --fail-on weak.
		if destination {
			f.Triage, f.TriageReason = finding.TriageReview, "security-destination"
		} else {
			f.Triage, f.TriageReason = finding.TriageReview, "weak-digest-purpose-unresolved"
			f.Purpose = finding.PurposeUnknown
		}
	case f.Role == "hash" || f.Role == "digest":
		if securityPurpose(f.Function) {
			f.Triage, f.TriageReason = finding.TriageReview, "security-purpose-function"
		} else if securityCaller {
			f.Triage, f.TriageReason = finding.TriageReview, "security-purpose-call-chain"
		} else {
			f.Triage, f.TriageReason = finding.TriageBackground, "digest-purpose-unresolved"
			f.Purpose = finding.PurposeUnknown
		}
	default:
		f.Triage, f.TriageReason = finding.TriageReview, "security-operation"
	}
}

func brokenFlags(flags []string) bool {
	return slices.Contains(flags, "weak") || slices.Contains(flags, "deprecated")
}

// securityCallChain follows local helper calls from an explicit security
// argument or a security-named caller. It never treats a primitive name as a
// purpose and stops after eight hops, matching the resolver's call budget.
func securityCallChain(obs []observe.Observation) map[string]bool {
	marked := map[string]bool{}
	local := map[string]bool{}
	for _, o := range obs {
		if o.Function != "" {
			local[o.Function] = true
		}
	}
	for _, o := range obs {
		if o.Kind != observe.KindCall || o.Function == "" {
			continue
		}
		if securityPurpose(o.Function) {
			marked[o.Function] = true
		}
		if local[o.Symbol] && !strings.ContainsAny(o.Symbol, ".:") {
			for _, a := range o.Args {
				if a.Kind == observe.ArgIdentifier && securityDestinationName(a.Value) {
					marked[o.Symbol] = true
					break
				}
			}
		}
	}
	for hop := 0; hop < 8; hop++ {
		changed := false
		for _, o := range obs {
			if o.Kind == observe.KindCall && marked[o.Function] && local[o.Symbol] && !strings.ContainsAny(o.Symbol, ".:") && !marked[o.Symbol] {
				marked[o.Symbol] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return marked
}

// securityDestinations finds direct assignments and named call arguments that
// receive a value on the same source line. It makes no interprocedural claim.
func securityDestinations(obs []observe.Observation) map[int]bool {
	hints := map[int]bool{}
	for _, o := range obs {
		switch o.Kind {
		case observe.KindAssignment:
			if securityDestinationName(o.Symbol) {
				hints[o.Line] = true
			}
		case observe.KindCall:
			for _, a := range o.Args {
				if securityDestinationName(a.Name) || (a.Kind == observe.ArgIdentifier && securityDestinationName(a.Value)) {
					hints[o.Line] = true
					break
				}
			}
		}
	}
	return hints
}

func securityDestinationName(name string) bool {
	var normalized strings.Builder
	for _, r := range name {
		if r >= 'A' && r <= 'Z' {
			normalized.WriteByte('_')
			normalized.WriteByte(byte(r + ('a' - 'A')))
		} else {
			normalized.WriteRune(r)
		}
	}
	name = strings.TrimPrefix(strings.ToLower(normalized.String()), "_")
	for _, suffix := range []string{"password", "secret", "nonce", "salt", "challenge", "session_stamp", "session_state", "session_id", "api_key", "private_key", "token", "iv", "credential"} {
		if name == suffix || strings.HasSuffix(name, "."+suffix) || strings.HasSuffix(name, "_"+suffix) {
			return true
		}
	}
	return false
}

var purposeWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("password passwords passwd secret secrets token tokens nonce salt session sessions " +
		"auth authn authenticate authentication authorize sign signs signed signing signer signature " +
		"verify verifies verified verifier verification encrypt encrypted encryption encryptor " +
		"decrypt decrypted decryption decryptor challenge otp totp hotp mfa credential credentials") {
		m[w] = true
	}
	return m
}()

// securityPurpose reports a function name that has a security word as a whole
// word: "signPayload" does, "assign_bucket" does not.
func securityPurpose(name string) bool {
	words := nameWords(name)
	for i, w := range words {
		if purposeWords[w] {
			return true
		}
		if i > 0 && w == "key" {
			switch words[i-1] {
			case "api", "private", "signing", "encryption":
				return true
			}
		}
	}
	return false
}

// nameWords splits a name at separators, digits and camelCase boundaries.
func nameWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	r := []rune(name)
	for i, c := range r {
		switch {
		case !unicode.IsLetter(c):
			flush()
			continue
		case unicode.IsUpper(c) && i > 0 && (unicode.IsLower(r[i-1]) || i+1 < len(r) && unicode.IsLower(r[i+1])):
			flush()
		}
		cur = append(cur, c)
	}
	flush()
	return words
}
