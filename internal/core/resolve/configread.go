package resolve

import (
	"fmt"
	"regexp"
	"strings"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/trace"
)

// configRead is an expression that reads a config key at run time.
type configRead struct {
	Key string
	// Default is the fallback written in the code, if any.
	Default    string
	HasDefault bool
	// Kind says where the key lives: "environment" or "property".
	Kind string
}

// The read forms below are library conventions, not algorithm knowledge: the
// expressions by which a program reads an environment variable or a
// properties key. Each pattern accepts only a string-literal key (and string
// literal default); an expression that builds the key is not a read this
// package can follow. They are the whole of what the scanner understands as a
// config read, in one place so that a new form is one line.
const (
	strLit    = `(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')`
	optDefArg = `(?:\s*,\s*` + strLit + `)?`
)

type readForm struct {
	re   *regexp.Regexp
	kind string
}

var readForms = map[string][]readForm{
	"python": {
		{regexp.MustCompile(`^os\.environ\[\s*` + strLit + `\s*\]$`), "environment"},
		{regexp.MustCompile(`^os\.environ\.get\(\s*` + strLit + optDefArg + `\s*\)$`), "environment"},
		{regexp.MustCompile(`^os\.getenv\(\s*` + strLit + optDefArg + `\s*\)$`), "environment"},
	},
	"java": {
		{regexp.MustCompile(`^System\.getenv\(\s*` + strLit + `\s*\)$`), "environment"},
		{regexp.MustCompile(`^System\.getProperty\(\s*` + strLit + optDefArg + `\s*\)$`), "property"},
		{regexp.MustCompile(`^[A-Za-z_$][\w$.]*\.getProperty\(\s*` + strLit + optDefArg + `\s*\)$`), "property"},
	},
	"go": {
		{regexp.MustCompile(`^os\.Getenv\(\s*` + strLit + `\s*\)$`), "environment"},
		{regexp.MustCompile(`^viper\.Get(?:String)?\(\s*` + strLit + `\s*\)$`), "property"},
	},
}

// parseConfigRead recognises a config read in the text of an expression.
func parseConfigRead(lang, text string) (configRead, bool) {
	text = strings.TrimSpace(text)
	for _, form := range readForms[lang] {
		m := form.re.FindStringSubmatchIndex(text)
		if m == nil {
			continue
		}
		group := func(i int) (string, bool) {
			if 2*i+1 >= len(m) || m[2*i] < 0 {
				return "", false
			}
			return text[m[2*i]:m[2*i+1]], true
		}
		key, ok1 := group(1)
		if !ok1 {
			key, _ = group(2)
		}
		if key == "" {
			continue
		}
		cr := configRead{Kind: form.kind, Key: key}
		if d, ok := group(3); ok {
			cr.Default, cr.HasDefault = d, true
		} else if d, ok := group(4); ok {
			cr.Default, cr.HasDefault = d, true
		}
		return cr, true
	}
	return configRead{}, false
}

// configPass looks up the config read in a sink call's argument, if there is
// one. One value found makes one low-confidence observation, several make a
// group of alternatives (one ambiguous finding), none leaves the observation
// as it is with a note that shows the expression.
func (f *fileCtx) configPass(o observe.Observation) []observe.Observation {
	r := f.r
	if r.opts.Sinks == nil {
		return []observe.Observation{o}
	}
	for _, rd := range f.reads(o) {
		ai, ok := pickArg(o.Args, rd.Name, rd.Arg)
		if !ok {
			continue
		}
		a := o.Args[ai]
		if a.Resolved != "" || a.Kind == observe.ArgLiteral || a.Kind == observe.ArgUnknown {
			continue
		}
		cr, expr, ok := f.findConfigRead(o, a)
		if !ok {
			continue
		}
		return f.lookupAlternatives(o, ai, cr, expr)
	}
	return []observe.Observation{o}
}

// findConfigRead finds the config read an argument stands for: the argument
// itself, or the single plain assignment of the identifier in the same
// function. expr is the text to show.
func (f *fileCtx) findConfigRead(o observe.Observation, a observe.Arg) (configRead, string, bool) {
	if cr, ok := parseConfigRead(o.Lang, a.Value); ok {
		return cr, a.Value, true
	}
	if a.Kind != observe.ArgIdentifier || strings.Contains(a.Value, ".") {
		return configRead{}, "", false
	}
	as := f.assigns[assignKey(o.Function, o.Class, a.Value)]
	if len(as) != 1 || len(as[0].Args) != 1 {
		return configRead{}, "", false
	}
	rhs := as[0].Args[0]
	if rhs.Kind == observe.ArgLiteral || rhs.Resolved != "" {
		return configRead{}, "", false
	}
	cr, ok := parseConfigRead(o.Lang, rhs.Value)
	if !ok {
		return configRead{}, "", false
	}
	return cr, fmt.Sprintf("%s (line %d)", as[0].Raw, as[0].Line), true
}

// lookupAlternatives turns a config read into candidate observations.
func (f *fileCtx) lookupAlternatives(o observe.Observation, ai int, cr configRead, expr string) []observe.Observation {
	r := f.r
	r.nConfig.Add(1)
	src := r.config()
	var vals []ConfigValue
	if src != nil {
		vals = src.Lookup(cr.Key)
	}
	// distinct values, each with its sources
	type cand struct {
		value   string
		sources []string
		steps   []trace.Step
	}
	var cands []cand
	idx := map[string]int{}
	for _, v := range vals {
		i, ok := idx[v.Value]
		if !ok {
			i = len(cands)
			idx[v.Value] = i
			cands = append(cands, cand{value: v.Value})
		}
		cands[i].sources = append(cands[i].sources, fmt.Sprintf("%s:%d", v.File, v.Line))
		cands[i].steps = trace.Append(cands[i].steps, trace.Step{File: v.File, Line: v.Line, Kind: "config", Symbol: cr.Key})
	}
	if cr.HasDefault {
		i, ok := idx[cr.Default]
		if !ok {
			i = len(cands)
			idx[cr.Default] = i
			cands = append(cands, cand{value: cr.Default})
		}
		cands[i].sources = append(cands[i].sources, "the default written in the code")
	}
	where := fmt.Sprintf("reads %s %q (%s)", cr.Kind, cr.Key, expr)
	if len(cands) == 0 {
		n := 0
		if src != nil {
			n = src.Files()
		}
		o.Via = joinVia(o.Via, fmt.Sprintf("%s: the value is set at run time and the repository's config files declare none (%d searched)", where, n))
		return []observe.Observation{o}
	}
	var out []observe.Observation
	group := ""
	if len(cands) > 1 {
		group = fmt.Sprintf("cfg:%s:%d:%d:%s", o.File, o.Line, o.Col, cr.Key)
	}
	for _, c := range cands {
		s := o
		s.Args = append([]observe.Arg(nil), o.Args...)
		s.Args[ai] = observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: c.value, Name: o.Args[ai].Name}
		s.Via = joinVia(o.Via, fmt.Sprintf("%s: value %q from %s; the deployed value may differ", where, c.value, strings.Join(c.sources, ", ")))
		s.Trace = trace.Append(c.steps, o.Trace...)
		s.Group = group
		s.MaxConfidence = "low"
		out = append(out, s)
	}
	return out
}
