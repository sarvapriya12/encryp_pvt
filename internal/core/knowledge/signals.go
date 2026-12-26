package knowledge

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// SignalKinds is the closed vocabulary of missing-crypto signal kinds. A signal
// describes a place where cryptography may be missing; it is a candidate for
// review, never a finding of fact.
var SignalKinds = map[string]bool{
	"plaintext-transport": true, // data sent over an unprotected channel
	"plaintext-storage":   true, // sensitive data stored unprotected
	"missing-integrity":   true, // data accepted without a MAC or signature check
	"missing-auth":        true, // peer or caller not authenticated
	"missing-validation":  true, // certificate, signature or token check absent or disabled
	"weak-randomness":     true, // security value from a non-cryptographic source
	"other":               true,
}

// SignalFlags are the finding flags a signal may set. At least one of
// missing-crypto and insecure-config is required, which is what marks a finding
// as a signal.
var SignalFlags = map[string]bool{
	"missing-crypto": true, "insecure-config": true, "weak": true, "deprecated": true,
}

// SignalOn is the closed vocabulary of observation kinds a pattern can match.
var SignalOn = map[string]bool{"call": true, "config-key": true, "literal": true, "constant": true, "definition": true, "assignment": true}

// signalWording are the only openings a signal message may have: a signal
// nominates a candidate, it never states a fact.
var signalWording = []string{"possible missing protection", "possible insecure configuration"}

var signalSeverities = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}
var signalConfidences = map[string]bool{"high": true, "medium": true, "low": true}

// SignalTest is a test of one string (an argument, a config value, a literal).
// Every condition that is present must hold; the string is read as written.
type SignalTest struct {
	// Equals: the whole string equals one entry, ignoring case. An entry that
	// starts with "*." also matches any dotted name that ends with the rest
	// ("*.CERT_NONE" matches ssl.CERT_NONE and crypto/tls.CERT_NONE).
	Equals []string `json:"equals,omitempty"`
	// Tokens: the string split at spaces, commas, semicolons, colons and bars has
	// a token equal to one entry, ignoring case.
	Tokens []string `json:"tokens,omitempty"`
	// Regex is an RE2 expression, applied unanchored.
	Regex string `json:"regex,omitempty"`
	// NotRegex must not match (RE2 has no look-around; this is its negation).
	NotRegex string `json:"not_regex,omitempty"`
	// URLSchemes: the whole string is one URL (no spaces, a real host) whose
	// scheme is one of these. The host is checked against the pattern's
	// exclude_hosts classes.
	URLSchemes []string `json:"url_schemes,omitempty"`
	// Fixed: the argument is decided by the source text alone (a literal, an
	// array of literals, or a variable that only holds those; see FixedForm).
	// Only on call arguments and with no other condition. The value is never
	// put into the finding.
	Fixed bool `json:"fixed,omitempty"`
	// IdentifierOnly requires a call argument to be an identifier (variable or
	// attribute), never a literal or call expression.
	IdentifierOnly bool `json:"identifier_only,omitempty"`
}

// FixedForm is an expression that is fixed by its text. A first capture group,
// when present, names a variable that must itself be fixed (a conversion).
type FixedForm struct {
	Languages []string `json:"languages"`
	Regex     string   `json:"regex"`
	// Mutable: the result is storage that other code can overwrite.
	Mutable bool `json:"mutable,omitempty"`
	// InlineOnly: counts only written directly at the use, not through a
	// variable (a new empty array is usually filled before it is used).
	InlineOnly bool `json:"inline_only,omitempty"`
}

// SignalArg tests one argument of a call: the keyword (or field) with Name, the
// positional Index, or, with neither, any argument.
type SignalArg struct {
	Name  string `json:"name,omitempty"`
	Index *int   `json:"index,omitempty"`
	SignalTest
}

// SignalHint says that the code around the match must look security related
// (the enclosing function name or the source text of the observation matches).
type SignalHint struct {
	FunctionRegex string `json:"function_regex,omitempty"`
	RawRegex      string `json:"raw_regex,omitempty"`
}

// SignalPattern is one way a signal shows up in one family of languages. The
// engine matches it against the observations of a file; the data names APIs,
// the code names none.
type SignalPattern struct {
	ID        string   `json:"id"`
	Languages []string `json:"languages"`
	// On lists the observation kinds matched: call, config-key, literal, constant.
	On []string `json:"on"`
	// Symbols are exact callee or key names (after import qualification), or
	// "*.name" for any receiver. Keys match the last segment of the symbol.
	// A pattern with neither selects every observation of its kinds.
	Symbols     []string `json:"symbols,omitempty"`
	Keys        []string `json:"keys,omitempty"`
	SymbolRegex string   `json:"symbol_regex,omitempty"`
	// Fold makes Keys ignore case, "_" and "-".
	Fold bool `json:"fold,omitempty"`
	// Args: every test must hold (calls only).
	Args []SignalArg `json:"args,omitempty"`
	// Value tests the value of a config-key, constant or literal.
	Value *SignalTest `json:"value,omitempty"`
	// RawRegex is applied to the source text of the observation.
	RawRegex string      `json:"raw_regex,omitempty"`
	Hint     *SignalHint `json:"hint,omitempty"`
	// NoCalls and Params apply to definitions: the body makes no call, and the
	// definition has this many parameters.
	NoCalls bool `json:"no_calls,omitempty"`
	Params  int  `json:"params,omitempty"`
	// RequiresImport: the file imports one of these (exact, or as a package
	// prefix: "requests" covers "requests.adapters").
	RequiresImport []string `json:"requires_import,omitempty"`
	// ExcludeHosts lists host class ids; a URL whose host is in one is skipped.
	ExcludeHosts []string `json:"exclude_hosts,omitempty"`
	Confidence   string   `json:"confidence,omitempty"`
	// Evidence overrides the evidence level (mentioned or called). By default
	// calls and config keys are called, literals and constants mentioned.
	Evidence string `json:"evidence,omitempty"`
	// Detail is the short sentence that says what was seen.
	Detail string `json:"detail,omitempty"`
	// HostSets are the host classes named by ExcludeHosts, filled by the loader.
	HostSets []HostClass `json:"-"`
}

// HostClass is a set of hosts that never makes a signal: loopback, hosts
// reserved for documentation and examples, XML namespace hosts.
type HostClass struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	// Names are host names; a name also covers every subdomain of it.
	Names []string `json:"names,omitempty"`
	// CIDRs are IP ranges.
	CIDRs    []string `json:"cidrs,omitempty"`
	Sources  []Source `json:"sources"`
	ReviewBy string   `json:"review_by"`
}

// Signal is one missing-crypto pattern. The descriptive fields document it; the
// Patterns drive the scanner.
type Signal struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Kind        string   `json:"kind"`
	Languages   []string `json:"languages,omitempty"`
	Indicators  []string `json:"indicators,omitempty"`
	// Candidate must be true: the scanner nominates, it never claims.
	Candidate bool     `json:"candidate"`
	Notes     string   `json:"notes,omitempty"`
	Sources   []Source `json:"sources"`
	ReviewBy  string   `json:"review_by"`

	// The fields below drive matching (additive, schema_version stays 1). A
	// signal without Patterns is documentation only.

	// Flags are the finding flags: missing-crypto and/or insecure-config, plus
	// weak or deprecated where the pattern says so.
	Flags    []string `json:"flags,omitempty"`
	Severity string   `json:"severity,omitempty"`
	// Primitive is the finding primitive (default "protocol").
	Primitive string `json:"primitive,omitempty"`
	// Confidence is the default for the patterns (high, medium, low).
	Confidence string `json:"confidence,omitempty"`
	// Message opens with "possible missing protection" or "possible insecure
	// configuration".
	Message string `json:"message,omitempty"`
	// DeferToAlgorithm drops the signal on a line where an algorithm finding
	// already reports the same use (the algorithm finding carries the flags).
	DeferToAlgorithm bool `json:"defer_to_algorithm,omitempty"`
	// Status overrides the finding status (default "resolved", or "unknown").
	Status string `json:"status,omitempty"`
	// InventoryOnly marks an informational inventory signal that is triaged as
	// background and requires no defect flags.
	InventoryOnly bool `json:"inventory_only,omitempty"`
	// AtArgument reports the finding on the matched call argument's line
	// (when the reader recorded it) rather than the first line of the call.
	AtArgument bool            `json:"at_argument,omitempty"`
	Patterns   []SignalPattern `json:"patterns,omitempty"`
}

type signalFile struct {
	SchemaVersion int         `json:"schema_version"`
	HostClasses   []HostClass `json:"host_classes,omitempty"`
	FixedForms    []FixedForm `json:"fixed_forms,omitempty"`
	Signals       []Signal    `json:"signals"`
}

func (kb *KB) addSignals(f signalFile) error {
	var errs []error
	seen := map[string]bool{}
	for _, s := range kb.signals {
		seen[s.ID] = true
	}
	for i, ff := range f.FixedForms {
		who := fmt.Sprintf("fixed form %d", i)
		if _, err := regexp.Compile(ff.Regex); err != nil || ff.Regex == "" {
			errs = append(errs, fmt.Errorf("%s: bad regex %q", who, ff.Regex))
		}
		if len(ff.Languages) == 0 {
			errs = append(errs, fmt.Errorf("%s: needs languages", who))
		}
		for _, l := range ff.Languages {
			if !Languages[l] {
				errs = append(errs, fmt.Errorf("%s: unknown language %q", who, l))
			}
		}
	}
	kb.fixedForms = append(kb.fixedForms, f.FixedForms...)
	seenHost := map[string]bool{}
	hosts := map[string]HostClass{}
	for _, h := range f.HostClasses {
		who := "host class " + h.ID
		if h.ID == "" {
			errs = append(errs, fmt.Errorf("host class needs an id: %+v", h))
			continue
		}
		if seenHost[h.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", who))
		}
		seenHost[h.ID] = true
		if h.Description == "" {
			errs = append(errs, fmt.Errorf("%s: needs a description", who))
		}
		if len(h.Names) == 0 && len(h.CIDRs) == 0 {
			errs = append(errs, fmt.Errorf("%s: needs names or cidrs", who))
		}
		for _, n := range h.Names {
			if n == "" || n != strings.ToLower(n) || strings.ContainsAny(n, " /:@") || strings.HasSuffix(n, ".") {
				errs = append(errs, fmt.Errorf("%s: name %q must be a lower-case host name without a trailing dot", who, n))
			}
		}
		for _, c := range h.CIDRs {
			if _, err := netip.ParsePrefix(c); err != nil {
				errs = append(errs, fmt.Errorf("%s: bad cidr %q", who, c))
			}
		}
		_, serrs := checkSources(who, h.Sources)
		errs = append(errs, serrs...)
		if _, err := parseDate(h.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
		}
		hosts[h.ID] = h
	}
	for _, s := range f.Signals {
		who := "signal " + s.ID
		if s.ID == "" {
			errs = append(errs, fmt.Errorf("signal needs an id: %+v", s))
			continue
		}
		if seen[s.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", who))
		}
		seen[s.ID] = true
		if s.Title == "" || s.Description == "" {
			errs = append(errs, fmt.Errorf("%s: needs a title and a description", who))
		}
		if !SignalKinds[s.Kind] {
			errs = append(errs, fmt.Errorf("%s: unknown kind %q", who, s.Kind))
		}
		if !s.Candidate {
			errs = append(errs, fmt.Errorf("%s: candidate must be true (a signal nominates, it never claims)", who))
		}
		for _, l := range s.Languages {
			if !Languages[l] {
				errs = append(errs, fmt.Errorf("%s: unknown language %q", who, l))
			}
		}
		_, serrs := checkSources(who, s.Sources)
		errs = append(errs, serrs...)
		if _, err := parseDate(s.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
		}
		errs = append(errs, checkSignalRules(who, s, seenHost)...)
		s.Patterns = append([]SignalPattern(nil), s.Patterns...)
		for i := range s.Patterns {
			for _, id := range s.Patterns[i].ExcludeHosts {
				if h, ok := hosts[id]; ok {
					s.Patterns[i].HostSets = append(s.Patterns[i].HostSets, h)
				}
			}
		}
		kb.signals = append(kb.signals, s)
	}
	return errors.Join(errs...)
}

// checkSignalRules validates the matching fields of a signal.
func checkSignalRules(who string, s Signal, hostIDs map[string]bool) []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(who+": "+format, a...)) }
	if len(s.Patterns) == 0 {
		return nil
	}
	if s.Message == "" {
		bad("needs a message")
	} else if !s.InventoryOnly {
		ok := false
		for _, w := range signalWording {
			if strings.HasPrefix(s.Message, w) {
				ok = true
			}
		}
		if !ok {
			bad("message must open with %q (a signal nominates, it never states a fact)", strings.Join(signalWording, "\" or \""))
		}
	}
	if s.Status != "" && s.Status != "resolved" && s.Status != "unknown" {
		bad("status must be resolved or unknown, got %q", s.Status)
	}
	main := false
	for _, f := range s.Flags {
		if !SignalFlags[f] {
			bad("unknown flag %q", f)
		}
		if f == "missing-crypto" || f == "insecure-config" {
			main = true
		}
	}
	if !main && !s.InventoryOnly {
		bad("flags must include missing-crypto or insecure-config")
	}
	if !signalSeverities[s.Severity] {
		bad("severity must be info, low, medium, high or critical, got %q", s.Severity)
	}
	if !signalConfidences[s.Confidence] {
		bad("confidence must be high, medium or low, got %q", s.Confidence)
	}
	ids := map[string]bool{}
	for i, p := range s.Patterns {
		pw := fmt.Sprintf("pattern %d", i)
		if p.ID != "" {
			pw = "pattern " + p.ID
		}
		if p.ID == "" {
			bad("%s: needs an id", pw)
		} else if ids[p.ID] {
			bad("%s: duplicate pattern id", pw)
		}
		ids[p.ID] = true
		errs = append(errs, checkPattern(who+": "+pw, p, hostIDs)...)
	}
	return errs
}

func checkPattern(who string, p SignalPattern, hostIDs map[string]bool) []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(who+": "+format, a...)) }
	if len(p.Languages) == 0 {
		bad("needs languages")
	}
	for _, l := range p.Languages {
		if !Languages[l] {
			bad("unknown language %q", l)
		}
	}
	if len(p.On) == 0 {
		bad("needs on (call, config-key, literal, constant, assignment)")
	}
	callOrAssignOnly := true
	valueKinds := false
	for _, o := range p.On {
		if !SignalOn[o] {
			bad("unknown on %q", o)
		}
		if o != "call" && o != "assignment" {
			callOrAssignOnly = false
		}
		if o == "literal" || o == "constant" {
			valueKinds = true
		}
	}
	for _, a := range p.Args {
		if t := a.SignalTest; t.Fixed && (len(t.Equals)+len(t.Tokens)+len(t.URLSchemes) > 0 || t.Regex+t.NotRegex != "") {
			bad("fixed takes no other condition")
		}
	}
	if (p.NoCalls || p.Params != 0) && (len(p.On) != 1 || p.On[0] != "definition" || len(p.Symbols) == 0) {
		bad("no_calls and params need on [\"definition\"] and symbols")
	}
	if len(p.Args) > 0 && !callOrAssignOnly {
		bad("args only apply to calls or assignments")
	}
	if p.Value != nil && callOrAssignOnly {
		bad("value does not apply to calls or assignments: use args")
	}
	if valueKinds && p.Value == nil && p.RawRegex == "" {
		bad("a literal or constant pattern needs a value test or raw_regex")
	}
	if len(p.Symbols) == 0 && len(p.Keys) == 0 && p.SymbolRegex == "" && len(p.Args) == 0 && p.Value == nil && p.RawRegex == "" {
		bad("matches everything: give symbols, keys, args, value or raw_regex")
	}
	for _, s := range append(append([]string(nil), p.Symbols...), p.Keys...) {
		if strings.TrimSpace(s) == "" {
			bad("empty symbol or key")
		}
	}
	checkRe := func(what, re string) {
		if re == "" {
			return
		}
		if _, err := regexp.Compile(re); err != nil {
			bad("%s: %v", what, err)
		}
	}
	checkRe("symbol_regex", p.SymbolRegex)
	checkRe("raw_regex", p.RawRegex)
	checkTest := func(what string, t SignalTest) {
		checkRe(what+".regex", t.Regex)
		checkRe(what+".not_regex", t.NotRegex)
		for _, sc := range t.URLSchemes {
			if sc == "" || sc != strings.ToLower(sc) || strings.ContainsAny(sc, ":/ ") {
				bad("%s: bad url scheme %q", what, sc)
			}
		}
		if !t.Fixed && len(t.Equals) == 0 && len(t.Tokens) == 0 && t.Regex == "" && t.NotRegex == "" && len(t.URLSchemes) == 0 {
			bad("%s: has no condition", what)
		}
	}
	if p.Value != nil {
		checkTest("value", *p.Value)
	}
	for i, a := range p.Args {
		what := fmt.Sprintf("args[%d]", i)
		if a.Name != "" && a.Index != nil {
			bad("%s: give name or index, not both", what)
		}
		if a.Index != nil && *a.Index < 0 {
			bad("%s: index must not be negative", what)
		}
		checkTest(what, a.SignalTest)
	}
	if p.Hint != nil {
		if p.Hint.FunctionRegex == "" && p.Hint.RawRegex == "" {
			bad("hint has no condition")
		}
		checkRe("hint.function_regex", p.Hint.FunctionRegex)
		checkRe("hint.raw_regex", p.Hint.RawRegex)
	}
	for _, h := range p.ExcludeHosts {
		if !hostIDs[h] {
			bad("unknown host class %q", h)
		}
	}
	if p.Evidence != "" && p.Evidence != "mentioned" && p.Evidence != "called" {
		bad("evidence must be mentioned or called, got %q", p.Evidence)
	}
	if p.Confidence != "" && !signalConfidences[p.Confidence] {
		bad("confidence must be high, medium or low, got %q", p.Confidence)
	}
	return errs
}

// FixedForms returns the expressions that are fixed by their text.
func (kb *KB) FixedForms() []FixedForm { return kb.fixedForms }

// Signals returns every missing-crypto signal sorted by ID.
func (kb *KB) Signals() []Signal {
	out := append([]Signal(nil), kb.signals...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
