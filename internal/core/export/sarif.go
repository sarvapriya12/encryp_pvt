// Package export writes findings in formats other tools read. Output depends
// only on the findings: no timestamps, identifiers or absolute paths.
package export

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"sort"
	"strings"

	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/finding"
)

// MaxSARIFResults is GitHub code scanning's limit on results in one run.
const MaxSARIFResults = 25000

type m = map[string]any

// Describe names what a finding is in a few words.
func Describe(f finding.Finding) string {
	switch f.Status {
	case finding.StatusUnknown:
		return "unresolved cryptography"
	case finding.StatusAmbiguous:
		var c []string
		for _, x := range f.Candidates {
			c = append(c, x.Algorithm)
		}
		return "one of " + strings.Join(c, " | ")
	}
	s := f.Algorithm
	if s == "" {
		if f.IsSignal() {
			return "possible protection problem"
		}
		return "cryptography"
	}
	if f.Mode != "" {
		s += " mode " + f.Mode
	}
	if f.Iterations > 0 {
		s += fmt.Sprintf(" %d iterations", f.Iterations)
	}
	if f.KeyBits > 0 {
		s += fmt.Sprintf(" %d-bit", f.KeyBits)
	}
	if f.Curve != "" {
		s += " curve " + f.Curve
	}
	if f.Hash != "" && f.Hash != f.Algorithm {
		s += " with " + f.Hash
	}
	if f.Padding != "" {
		s += " padding " + f.Padding
	}
	return s
}

// Advice is the policy and replacement part of a finding, one entry per
// verdict, empty when there is none.
func Advice(f finding.Finding) []string { return advice(f, false) }

// Brief is Advice for people reading a terminal: short source names and notes.
func Brief(f finding.Finding) []string { return advice(f, true) }

func advice(f finding.Finding, brief bool) []string {
	var out []string
	for _, v := range f.Policy {
		when := "from"
		if v.InForce {
			when = "since"
		}
		source := v.Source
		if brief {
			source, _, _ = strings.Cut(source, ":")
		}
		s := fmt.Sprintf("%s policy: %s %s %s", v.Profile, v.Kind, when, v.Effective)
		if v.Statement != "" {
			s += fmt.Sprintf(" %q", v.Statement)
		}
		out = append(out, s+" ["+source+"]")
	}
	if r := f.Replacement; r != nil && len(r.To) > 0 {
		s := "consider " + strings.Join(r.To, " or ")
		note := r.Note
		if brief {
			note = ""
			if strings.HasPrefix(r.Note, advise.Unconfirmed) {
				note = "unconfirmed"
			}
		}
		if note != "" {
			s += " (" + note + ")"
		}
		out = append(out, s)
	}
	return out
}

func message(f finding.Finding) string {
	parts := []string{Describe(f)}
	if f.Role != "" {
		parts[0] += " used for " + f.Role
	}
	if f.Evidence != "" {
		parts = append(parts, "evidence: "+f.Evidence)
	}
	if len(f.Flags) > 0 {
		parts = append(parts, "flags: "+strings.Join(f.Flags, ", "))
	}
	parts = append(parts, Advice(f)...)
	if f.Status != finding.StatusResolved && f.Detail != "" {
		parts = append(parts, f.Detail)
	}
	if f.IsSignal() && f.Detail != "" {
		parts = append(parts, f.Detail)
	}
	return strings.Join(parts, ". ") + "."
}

var sarifLevel = map[string]string{advise.High: "error", advise.Medium: "warning"}

var securitySeverity = map[string]string{advise.High: "8.0", advise.Medium: "5.0", advise.Low: "3.0"}

// SARIF writes a SARIF 2.1.0 log with one run. It returns the number of
// findings left out because of MaxSARIFResults; the least severe go first.
func SARIF(w io.Writer, doc finding.Document, version string) (dropped int, err error) {
	fs := slices.Clone(doc.Findings)
	if len(fs) > MaxSARIFResults {
		sort.SliceStable(fs, func(i, j int) bool { return advise.Rank(fs[i].Severity) < advise.Rank(fs[j].Severity) })
		dropped = len(fs) - MaxSARIFResults
		fs = fs[:MaxSARIFResults]
	}

	worst := map[string]string{}
	for _, f := range fs {
		if s, ok := worst[f.Rule]; !ok || advise.Rank(f.Severity) < advise.Rank(s) {
			worst[f.Rule] = f.Severity
		}
	}
	ids := make([]string, 0, len(worst))
	for id := range worst {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	index := map[string]int{}
	rules := []m{}
	for i, id := range ids {
		index[id] = i
		props := m{"tags": []string{"security", "cryptography"}}
		if s := securitySeverity[worst[id]]; s != "" {
			props["security-severity"] = s
		}
		help := "Review the algorithm named in each result and the dated source of any policy verdict. " +
			"A result reports what the code calls or names; it is not a proof that the use is exploitable."
		rules = append(rules, m{
			"id":               id,
			"shortDescription": m{"text": "Cryptography use matched by " + id},
			"fullDescription":  m{"text": "encryp-inv rule " + id + " matched an API call, configuration value or key in the scanned files."},
			"help":             m{"text": help},
			"properties":       props,
		})
	}

	results := []m{}
	for _, f := range fs {
		level := sarifLevel[f.Severity]
		if level == "" {
			level = "note"
		}
		region := m{"startLine": max(f.Line, 1)}
		if f.Col > 0 {
			region["startColumn"] = f.Col
		}
		r := m{
			"ruleId": f.Rule, "ruleIndex": index[f.Rule], "level": level,
			"message":    m{"text": message(f)},
			"properties": m{"encryp-inv:kind": f.Kind, "encryp-inv:triage": f.Triage, "encryp-inv:triageReason": f.TriageReason, "encryp-inv:severityReason": f.SeverityReason},
			"locations": []m{{"physicalLocation": m{
				"artifactLocation": m{"uri": (&url.URL{Path: f.File}).String()},
				"region":           region,
			}}},
		}
		if f.Purpose != "" {
			r["properties"].(m)["encryp-inv:purpose"] = f.Purpose
		}
		if f.TraceStatus != "" {
			r["properties"].(m)["encryp-inv:traceStatus"] = f.TraceStatus
		}
		if len(f.Trace) > 1 {
			locations := make([]m, 0, len(f.Trace))
			for _, step := range f.Trace {
				locations = append(locations, m{"location": m{
					"physicalLocation": m{"artifactLocation": m{"uri": (&url.URL{Path: step.File}).String()}, "region": m{"startLine": step.Line}},
					"message":          m{"text": strings.TrimSpace(step.Kind + " " + step.Symbol)},
				}})
			}
			r["codeFlows"] = []m{{"threadFlows": []m{{"locations": locations}}}}
		}
		if f.Fingerprint != "" {
			r["partialFingerprints"] = m{"encrypInv/v0": f.Fingerprint}
		}
		if s := f.Suppressed; s != nil {
			kind := "external"
			if s.Kind == "inline" {
				kind = "inSource"
			}
			r["suppressions"] = []m{{"kind": kind, "justification": s.Reason}}
		}
		results = append(results, r)
	}

	driver := m{"name": "encryp-inv", "rules": rules}
	if version != "" {
		driver["version"] = version
	}
	var depLeads []finding.Lead
	var unmodeledLeads []finding.Lead
	for _, lead := range doc.Leads {
		if lead.Kind == finding.LeadUnmodeledCall {
			unmodeledLeads = append(unmodeledLeads, lead)
		} else {
			depLeads = append(depLeads, lead)
		}
	}
	runProps := m{"encryp-inv:coverageGaps": doc.Coverage, "encryp-inv:dependencyLeads": depLeads}
	if len(unmodeledLeads) > 0 {
		runProps["encryp-inv:unmodeledCallLeads"] = unmodeledLeads
	}
	run := m{"tool": m{"driver": driver}, "results": results, "properties": runProps}
	if dropped > 0 {
		run["properties"].(m)["encryp-inv:resultsDropped"] = dropped
	}
	return dropped, encode(w, m{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs":    []m{run},
	})
}

func encode(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
