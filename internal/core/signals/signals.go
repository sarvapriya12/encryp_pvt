// Package signals finds places where cryptographic protection may be missing or
// disabled: a plain http:// or ftp:// or ldap:// endpoint, TLS certificate
// verification switched off, a deprecated protocol version, a JWT with the
// algorithm none, a non-cryptographic random generator that looks security
// related, a cleartext listener in a configuration file.
//
// # What a signal is
//
// A signal is a candidate, never a fact. Every finding it produces carries the
// flag missing-crypto and/or insecure-config, a message that opens with
// "possible missing protection" or "possible insecure configuration", the
// evidence that was seen and a confidence. Sensitivity of the data and the
// intent of the author cannot be known from source text, so the wording stays
// "possible".
//
// # Rules live in data
//
// The engine here knows no API name, no host, no protocol version. Everything
// that says "this call, with this argument, is a candidate" is a pattern in
// data/knowledge/signals.json (schema: docs/KNOWLEDGE_SCHEMA.md, types:
// knowledge.Signal and knowledge.SignalPattern). A pattern selects
// observations by kind (call, config-key, literal, constant), language, symbol
// or key, and tests their arguments or value (equals, tokens, regex, URL
// scheme). Adding a language is adding patterns.
//
// # Honesty rules, as implemented here
//
//   - Readers never emit comments or prose, so nothing here fires inside them;
//     the engine only ever sees code, constants and configuration values.
//   - A URL signal needs a string that is one whole URL with a real host. The
//     host is checked against host classes from data (loopback, reserved
//     documentation and example names, XML namespace hosts) and excluded when
//     the pattern says so.
//   - Findings in test or vendored files are tagged and carried, never hidden.
//   - A signal may defer to the algorithm findings (defer_to_algorithm): where
//     an algorithm finding already reports the same use on the same line, the
//     signal is dropped, so one use is not reported twice.
//   - Evidence strings never carry URL credentials or query strings.
//
// The package knows nothing about flags, stdout or the environment, and never
// reads a file: it works on observations.
package signals

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/trace"
)

// EnvMatch is a resolved environment-variable-backed setting for a runtime-controlled signal.
type EnvMatch struct {
	Name    string
	Var     string
	Default string
	Helper  string
	File    string
	Line    int
}

// EnvLookup resolves an identifier used in a signal observation to its env-backed setting.
type EnvLookup func(o observe.Observation, name string) (EnvMatch, bool)

// Hit is one signal finding with the data record that produced it.
type Hit struct {
	Finding finding.Finding
	Signal  string
	Pattern string
}

// Engine matches the observations of one file at a time against the signal
// patterns of a knowledge base. It is immutable and safe for concurrent use.
type Engine struct {
	rules []*rule
	forms []fixedForm
}

type rule struct {
	sig  knowledge.Signal
	pats []*pattern
}

// New compiles the signals of kb. A knowledge base without signals gives an
// empty engine. The loader validates the data, so an error here means a bug.
func New(kb *knowledge.KB) (*Engine, error) {
	e := &Engine{}
	if kb == nil {
		return e, nil
	}
	var err error
	if e.forms, err = compileForms(kb.FixedForms()); err != nil {
		return nil, fmt.Errorf("fixed forms: %w", err)
	}
	for _, s := range kb.Signals() {
		if len(s.Patterns) == 0 {
			continue
		}
		r := &rule{sig: s}
		for _, p := range s.Patterns {
			cp, err := compilePattern(p)
			if err != nil {
				return nil, fmt.Errorf("signal %s: pattern %s: %w", s.ID, p.ID, err)
			}
			r.pats = append(r.pats, cp)
		}
		e.rules = append(e.rules, r)
	}
	return e, nil
}

// Empty reports whether the engine has no rules.
func (e *Engine) Empty() bool { return e == nil || len(e.rules) == 0 }

// Covered says whether an algorithm finding already sits on a line of the file
// being matched. It may be nil.
type Covered func(line int) bool

// MatchFile returns the signal findings of one file: obs are the observations
// of that file, ctxTag the walker's context tag (normal, test, vendored). The
// findings are unsorted and have no fingerprints; the scan engine finalises
// them together with the algorithm findings.
func (e *Engine) MatchFile(obs []observe.Observation, ctxTag string, covered Covered) []finding.Finding {
	return e.MatchFileWithEnv(obs, ctxTag, covered, nil)
}

// MatchFileWithEnv is MatchFile with an optional resolver for environment-backed settings.
func (e *Engine) MatchFileWithEnv(obs []observe.Observation, ctxTag string, covered Covered, envLookup EnvLookup) []finding.Finding {
	hits := e.matchFileHits(obs, ctxTag, covered, envLookup)
	if len(hits) == 0 {
		return nil
	}
	out := make([]finding.Finding, len(hits))
	for i, h := range hits {
		out[i] = h.Finding
	}
	return out
}

// MatchFileHits is MatchFile with the signal and pattern ids of each finding.
func (e *Engine) MatchFileHits(obs []observe.Observation, ctxTag string, covered Covered) []Hit {
	return e.matchFileHits(obs, ctxTag, covered, nil)
}

func (e *Engine) matchFileHits(obs []observe.Observation, ctxTag string, covered Covered, envLookup EnvLookup) []Hit {
	if e.Empty() || len(obs) == 0 {
		return nil
	}
	fi := newFileInfo(obs)
	fi.forms2 = e.forms
	cx := contextOf(ctxTag)
	var hits []Hit
	seen := map[string]bool{}
	for i, o := range obs {
		for _, r := range e.rules {
			for _, p := range r.pats {
				ev, argLine, marg, ok := p.match(fi, i)
				if !ok {
					continue
				}
				if r.sig.ID == "signal-plaintext-http" && fi.unixSocketReceiver(o) {
					continue
				}
				mo := o
				if r.sig.AtArgument && argLine > 0 && argLine != mo.Line {
					mo.Line = argLine
					mo.Col = 0
				}
				if r.sig.DeferToAlgorithm && covered != nil && covered(mo.Line) {
					continue
				}
				key := fmt.Sprintf("%s|%s|%d|%s", r.sig.ID, mo.File, mo.Line, ev)
				if seen[key] {
					continue
				}
				seen[key] = true
				f := r.finding(p, mo, ev, cx)
				if envLookup != nil && marg != nil && (r.sig.ID == "tls-setting-runtime-controlled" || r.sig.ID == "ssh-setting-runtime-controlled") {
					if ident := envArgIdent(marg); ident != "" {
						if m, ok := envLookup(o, ident); ok {
							f.Detail += formatEnvDetail(m)
							f.Trace = []trace.Step{
								{File: m.File, Line: m.Line, Kind: "constant", Symbol: m.Name},
								{File: f.File, Line: f.Line, Kind: "reported-use", Symbol: f.Rule},
							}
						}
					}
				}
				hits = append(hits, Hit{Finding: f, Signal: r.sig.ID, Pattern: p.p.ID})
			}
		}
	}
	return hits
}

func envArgIdent(a *observe.Arg) string {
	if a.Kind == observe.ArgIdentifier {
		return a.Value
	}
	if a.Kind == observe.ArgExpression {
		if idx := strings.Index(a.Value, " if "); idx > 0 {
			return strings.TrimSpace(a.Value[:idx])
		}
	}
	return ""
}

func formatEnvDetail(m EnvMatch) string {
	s := fmt.Sprintf("; %s is set from environment variable %s, a default is written", m.Name, m.Var)
	if isSafeDefaultLiteral(m.Default) {
		s = fmt.Sprintf("; %s is set from environment variable %s, written default '%s'", m.Name, m.Var, m.Default)
	}
	if m.Helper != "" {
		s += ", passed through " + m.Helper
	}
	return s + fmt.Sprintf(" (%s:%d)", m.File, m.Line)
}

func isSafeDefaultLiteral(v string) bool {
	if v == "" {
		return true
	}
	switch strings.ToLower(v) {
	case "true", "false", "yes", "no", "on", "off", "none", "null", "nil":
		return true
	}
	if len(v) > 10 {
		return false
	}
	dot := false
	for i, c := range v {
		if i == 0 && (c == '-' || c == '+') && len(v) > 1 {
			continue
		}
		if c == '.' && !dot && len(v) > 1 {
			dot = true
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func contextOf(tag string) string {
	switch tag {
	case "test", "vendored":
		return tag
	}
	return "security"
}

// finding builds the finding of a match. A signal is resolved without naming
// an algorithm; its evidence level follows the observation kind.
func (r *rule) finding(p *pattern, o observe.Observation, ev, cx string) finding.Finding {
	conf := p.p.Confidence
	if conf == "" {
		conf = r.sig.Confidence
	}
	evidence := "called"
	if o.Kind == observe.KindLiteral || o.Kind == observe.KindConstant {
		evidence = "mentioned"
	}
	if p.p.Evidence != "" {
		evidence = p.p.Evidence
	}
	prim := r.sig.Primitive
	if prim == "" {
		prim = "protocol"
	}
	flags := append([]string(nil), r.sig.Flags...)
	sort.Strings(flags)
	detail := r.sig.Message
	if p.p.Detail != "" {
		detail += ": " + p.p.Detail
	}
	if ev != "" {
		detail += " (evidence: " + ev + ")"
	}
	status := finding.StatusResolved
	if r.sig.Status != "" {
		status = r.sig.Status
	}
	f := finding.Finding{
		Rule: r.sig.ID, Severity: r.sig.Severity, File: o.File, Line: o.Line, Col: o.Col, Function: o.Function,
		Primitive: prim, Evidence: evidence, Flags: flags, Context: cx,
		Status: status, Detail: detail, Confidence: conf,
	}
	if r.sig.InventoryOnly {
		f.Kind = finding.KindControl
		f.Triage = finding.TriageBackground
		f.TriageReason = "inventory-only"
	}
	return f
}

// urlRe matches URLs so scheme and host are kept while credentials, path, query and fragment are dropped.
var urlRe = regexp.MustCompile(`(?i)([a-z][a-z0-9+.\-]*://)(?:[^/\s@]*@)?([^\s"'()/?#]+)(?:[^\s"'()]*)?`)

// clean strips URL credentials, path, query, and fragment from evidence text and clips it.
func clean(s string) string {
	s = urlRe.ReplaceAllString(s, "${1}${2}")
	return observe.ClipRaw(clip(s, 160))
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}
