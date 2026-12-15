package signals

import (
	"regexp"
	"strings"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
)

// A value is "fixed" when the source text alone decides it: a literal, an array
// of literals, a conversion of one, or a variable that only ever holds those.
// Which expressions count is data (knowledge.FixedForm). Anything that cannot
// be traced is not fixed, and an array that other code receives before the use
// may have been overwritten, so it is not fixed either.

const (
	maxFixedDepth = 4
	maxFixedSites = 32
)

type fixedForm struct {
	langs      map[string]bool
	re         *regexp.Regexp
	mutable    bool
	inlineOnly bool
}

func compileForms(forms []knowledge.FixedForm) ([]fixedForm, error) {
	var out []fixedForm
	for _, f := range forms {
		re, err := regexp.Compile(f.Regex)
		if err != nil {
			return nil, err
		}
		c := fixedForm{langs: map[string]bool{}, re: re, mutable: f.Mutable, inlineOnly: f.InlineOnly}
		for _, l := range f.Languages {
			c.langs[l] = true
		}
		out = append(out, c)
	}
	return out, nil
}

// origin is what is known about a fixed value.
type origin struct {
	text    string // the string, when it is one string literal
	mutable bool   // held in storage other code can overwrite
}

// fixed traces argument a of the call at.
func (fi *fileInfo) fixed(a observe.Arg, at observe.Observation, depth int, seen map[string]bool) (origin, bool) {
	switch a.Kind {
	case observe.ArgLiteral:
		if a.LitType == observe.LitString && a.Value != "" {
			return origin{text: a.Value}, true
		}
		return origin{}, a.LitType == observe.LitNumber
	case observe.ArgIdentifier:
		if a.Resolved != "" {
			return origin{text: a.Resolved}, true
		}
		return fi.fixedVar(strings.TrimPrefix(a.Value, "this."), at, depth, seen)
	}
	for _, f := range fi.forms2 {
		if !f.langs[at.Lang] || (f.inlineOnly && depth > 0) {
			continue
		}
		m := f.re.FindStringSubmatch(strings.TrimSpace(a.Value))
		if m == nil {
			continue
		}
		if len(m) > 1 && m[1] != "" { // a conversion of a variable
			o, ok := fi.fixedVar(m[1], at, depth, seen)
			return origin{mutable: f.mutable || o.mutable}, ok
		}
		return origin{mutable: f.mutable}, true
	}
	return origin{}, false
}

// fixedVar traces a variable as seen from the observation at.
func (fi *fileInfo) fixedVar(name string, at observe.Observation, depth int, seen map[string]bool) (origin, bool) {
	key := at.Function + "\x00" + at.Class + "\x00" + name
	if depth >= maxFixedDepth || seen[key] || name == "" || strings.ContainsAny(name, ".:()[] ") {
		return origin{}, false
	}
	seen[key] = true
	defer delete(seen, key)

	var local, outer []observe.Observation
	for _, x := range fi.byName[name] {
		switch {
		case x.Function == at.Function && x.Class == at.Class && at.Function != "":
			local = append(local, x)
		case x.Class == at.Class || x.Class == "":
			outer = append(outer, x)
		}
	}
	def, isDef := fi.defs[at.Function+"\x00"+at.Class]
	if isDef {
		for pi, p := range def.Args {
			if strings.TrimLeft(p.Value, "*") != name {
				continue
			}
			if len(local) > 0 {
				return origin{}, false
			}
			return fi.fixedParam(def, pi, depth, seen)
		}
	}
	from := local
	if len(from) == 0 {
		for _, x := range outer {
			// a field or module value, set outside any function or as this.name
			if x.Function == "" || lang.ResolveFacts(at.Lang).ClassFieldFlow {
				from = append(from, x)
			}
		}
	}
	if len(from) == 0 || len(from) > maxFixedSites {
		return origin{}, false
	}
	var res origin
	n := 0
	for _, x := range from {
		var o origin
		var ok bool
		switch {
		case x.Kind == observe.KindConstant:
			o, ok = origin{text: x.Value}, x.Value != ""
		case len(x.Args) != 1:
			return origin{}, false
		case x.Args[0].Kind == observe.ArgLiteral && x.Args[0].LitType == observe.LitNull:
			continue
		case fi.reshapes(x.Args[0], x.Lang, name):
			// name = copy of name: says nothing new about where it came from
			continue
		default:
			o, ok = fi.fixed(x.Args[0], x, depth+1, seen)
		}
		if !ok {
			return origin{}, false
		}
		if n > 0 && o.text != res.text {
			o.text = ""
		}
		res = origin{text: o.text, mutable: res.mutable || o.mutable}
		n++
	}
	if n == 0 || (res.mutable && fi.passedOn(name, at)) {
		return origin{}, false
	}
	return res, true
}

// reshapes reports whether the expression converts or copies the named variable.
func (fi *fileInfo) reshapes(a observe.Arg, lang, name string) bool {
	if a.Kind == observe.ArgIdentifier || a.Kind == observe.ArgLiteral {
		return false
	}
	for _, f := range fi.forms2 {
		if m := f.re.FindStringSubmatch(strings.TrimSpace(a.Value)); f.langs[lang] && len(m) > 1 && m[1] == name {
			return true
		}
	}
	return false
}

// fixedParam holds when every caller in the file passes a fixed value.
func (fi *fileInfo) fixedParam(def observe.Observation, pi, depth int, seen map[string]bool) (origin, bool) {
	sites := fi.calls[def.Function]
	if len(sites) == 0 || len(sites) > maxFixedSites {
		return origin{}, false
	}
	idx := pi
	if len(def.Args) > 0 && (def.Args[0].Value == "self" || def.Args[0].Value == "cls") {
		idx--
	}
	var res origin
	for n, c := range sites {
		if idx < 0 || idx >= len(c.Args) {
			return origin{}, false
		}
		o, ok := fi.fixed(c.Args[idx], c, depth+1, seen)
		if !ok {
			return origin{}, false
		}
		if n > 0 && o.text != res.text {
			o.text = ""
		}
		res = origin{text: o.text, mutable: res.mutable || o.mutable}
	}
	return res, true
}

// passedOn reports whether the variable is given to another call of the same
// function before the use. A call that only copies it back into itself reads it.
func (fi *fileInfo) passedOn(name string, at observe.Observation) bool {
	copies := map[int]string{} // line of name = copy of name, and its expression
	for _, x := range fi.byName[name] {
		if len(x.Args) == 1 && fi.reshapes(x.Args[0], x.Lang, name) {
			copies[x.Line] = x.Args[0].Value
		}
	}
	for _, o := range fi.obs {
		if o.Kind != observe.KindCall || o.Function != at.Function || o.Class != at.Class ||
			o.Line > at.Line || (o.Line == at.Line && o.Col >= at.Col) || strings.Contains(copies[o.Line], o.Symbol[strings.LastIndexByte(o.Symbol, '.')+1:]+"(") {
			continue
		}
		for _, a := range o.Args {
			if a.Value == name {
				return true
			}
		}
	}
	return false
}
