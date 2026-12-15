// Package jvmlike reads Kotlin, Scala and Groovy source files into
// observations. It uses the C-family token reader and emits observations using
// the file's own language; scan.Run remaps them to "java" so Java's JCA and
// BouncyCastle bindings apply without duplicating data.
package jvmlike

import (
	"context"
	"strings"

	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/cfamily"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := cfamily.New(f, nil)
	ts := s.Tokens
	skip := map[int]bool{}
	var classStack []string
	pendingClass := ""
	currentClass := func() string {
		var parts []string
		for _, c := range classStack {
			if c != "" {
				parts = append(parts, c)
			}
		}
		return strings.Join(parts, ".")
	}
	for i := 0; i < len(ts); i++ {
		t := ts[i]
		if t.Kind == 'i' && (t.Text == "class" || t.Text == "object" || t.Text == "interface") && (i == 0 || ts[i-1].Text != ".") {
			if t.Text == "object" && i > 0 && ts[i-1].Text == "companion" {
				pendingClass = ""
			} else if i+1 < len(ts) && ts[i+1].Kind == 'i' {
				pendingClass = ts[i+1].Text
			}
		}
		if t.Text == "{" {
			classStack = append(classStack, pendingClass)
			pendingClass = ""
		}
		if t.Text == "}" && len(classStack) > 0 {
			classStack = classStack[:len(classStack)-1]
		}
		if t.Kind == 'i' && t.Text == "import" && isStmtStart(ts, i) && i+1 < len(ts) {
			end := importEnd(ts, i)
			if end > i+1 {
				rawEnd := end - 1
				if end < len(ts) && ts[end].Text == ";" {
					rawEnd = end
				}
				raw := s.Raw(i, rawEnd)
				start := i + 1
				if start < end && ts[start].Text == "static" {
					start++
				}
				parseImportStmt(s, start, end, raw)
				for k := i; k < end; k++ {
					skip[k] = true
				}
				i = rawEnd
				continue
			}
		}
		if t.Kind == 'i' && t.Text == "const" && isStmtStart(ts, i) {
			nameAt, eqAt := findConstDecl(ts, i)
			if nameAt > i && eqAt > nameAt {
				vEnd := valueEndLine(ts, eqAt+1)
				if vEnd > eqAt+1 {
					s.DefineClass(currentClass(), ts[nameAt].Text, ts[eqAt+1:vEnd], nameAt)
				}
			}
		}
	}
	s.Assignments()
	s.Definitions(cfamily.FirstIdent)
	if err := s.Calls(ctx, skip); err != nil {
		return nil, err
	}
	if lang.SyntaxFacts(f.Lang).TrailingLambda {
		kotlinTrailingLambdas(s, skip)
	}
	return s.Finish(), nil
}

var kotlinNonCallKeywords = map[string]bool{
	"if": true, "else": true, "for": true, "while": true, "when": true,
	"try": true, "catch": true, "finally": true, "fun": true, "class": true,
	"object": true, "interface": true, "enum": true, "data": true, "sealed": true,
	"annotation": true, "package": true, "import": true, "val": true, "var": true,
	"return": true, "throw": true, "init": true, "get": true, "set": true,
	"constructor": true, "companion": true, "do": true, "override": true,
}

var kotlinDeclPrev = map[string]bool{
	"class": true, "interface": true, "object": true, "enum": true,
	"fun": true, "package": true, "import": true, ":": true,
}

// kotlinLambdaWindow is how many tokens a trailing lambda may span and still be
// read as a call. It also bounds the work done for each opening brace.
const kotlinLambdaWindow = 48

// kotlinTrailingLambdas reads "name { a, b -> ... }" as a call to name with the
// lambda as its argument. Class and function bodies follow a type name in the
// same way, so only a short block that opens with a parameter list counts.
func kotlinTrailingLambdas(s *cfamily.Source, skip map[int]bool) {
	ts := s.Tokens
	for i := 0; i < len(ts); i++ {
		if ts[i].Kind != 'i' || skip[i] || kotlinNonCallKeywords[ts[i].Text] {
			continue
		}
		// "object : Name {" is an anonymous implementation, as "new Name() {" is
		// in Java.
		if i > 1 && ts[i-1].Text == ":" && ts[i-2].Text == "object" {
			if i+1 < len(ts) && ts[i+1].Text == "{" {
				s.Add(observe.KindCall, i, s.Qualified(ts[i].Text), "", nil, s.Raw(i-2, i))
			}
			continue
		}
		if i > 0 && kotlinDeclPrev[ts[i-1].Text] {
			continue
		}
		// The later parts of a dotted name are read with its first part. A name
		// after "()." is a chained call and is read on its own.
		if i > 1 && ts[i-1].Text == "." && ts[i-2].Kind == 'i' {
			continue
		}
		name := ts[i].Text
		end := i + 1
		for end+1 < len(ts) && ts[end].Text == "." && ts[end+1].Kind == 'i' {
			name += "." + ts[end+1].Text
			end += 2
		}
		if end >= len(ts) || ts[end].Text != "{" {
			continue
		}
		last := kotlinLambdaEnd(ts, end)
		if last < 0 {
			continue
		}
		arg := s.Argument(ts[end : last+1])
		s.Add(observe.KindCall, i, s.Qualified(name), "", []observe.Arg{arg}, s.Raw(i, last))
	}
}

// kotlinLambdaEnd returns the closing brace of a short lambda that opens at
// open and has "->" directly inside it, or -1.
func kotlinLambdaEnd(ts []cfamily.Token, open int) int {
	depth, arrow := 0, false
	for k := open; k < len(ts) && k-open <= kotlinLambdaWindow; k++ {
		switch ts[k].Text {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				if arrow {
					return k
				}
				return -1
			}
		case "-":
			if depth == 1 && k+1 < len(ts) && ts[k+1].Text == ">" {
				arrow = true
			}
		}
	}
	return -1
}

func isStmtStart(ts []cfamily.Token, i int) bool {
	if i == 0 {
		return true
	}
	prev := ts[i-1]
	return prev.Line < ts[i].Line || prev.Text == ";" || prev.Text == "{" || prev.Text == "}"
}

func importEnd(ts []cfamily.Token, i int) int {
	k := i + 1
	for k < len(ts) {
		if ts[k].Text == ";" {
			return k
		}
		if k > i+1 && ts[k].Line > ts[k-1].Line {
			return k
		}
		if ts[k].Text == "{" {
			if close := cfamily.Match(ts, k, "{", "}"); close >= 0 {
				k = close + 1
				continue
			}
			return k
		}
		k++
	}
	return k
}

func parseImportStmt(s *cfamily.Source, lo, hi int, raw string) {
	ts := s.Tokens
	start := lo
	depth := 0
	for k := lo; k < hi; k++ {
		switch ts[k].Text {
		case "{":
			depth++
		case "}":
			if depth > 0 {
				depth--
			}
		case ",":
			if depth == 0 {
				parseImportClause(s, start, k, raw)
				start = k + 1
			}
		}
	}
	parseImportClause(s, start, hi, raw)
}

func parseImportClause(s *cfamily.Source, lo, hi int, raw string) {
	if lo >= hi {
		return
	}
	ts := s.Tokens
	open := -1
	for k := lo; k < hi; k++ {
		if ts[k].Text == "{" {
			open = k
			break
		}
	}
	if open > lo {
		close := cfamily.Match(ts, open, "{", "}")
		if close > open && close < hi {
			prefix := strings.TrimSuffix(cfamily.Join(ts[lo:open]), ".")
			if prefix == "" {
				return
			}
			start := open + 1
			for k := open + 1; k <= close; k++ {
				if k == close || ts[k].Text == "," {
					parseBraceItem(s, prefix, start, k, raw)
					start = k + 1
				}
			}
			return
		}
	}
	sep, aliasIdx := -1, -1
	for k := lo; k < hi; k++ {
		if ts[k].Kind == 'i' && ts[k].Text == "as" && k+1 < hi && ts[k+1].Kind == 'i' {
			sep, aliasIdx = k, k+1
			break
		}
		if ts[k].Text == "=" && k+2 < hi && ts[k+1].Text == ">" && ts[k+2].Kind == 'i' {
			sep, aliasIdx = k, k+2
			break
		}
	}
	if sep > lo {
		sym := strings.TrimSuffix(cfamily.Join(ts[lo:sep]), ".")
		alias := ts[aliasIdx].Text
		if sym != "" && alias != "" && alias != "_" {
			s.Add(observe.KindImport, lo, sym, alias, nil, raw)
			s.Aliases[alias] = sym
		}
		return
	}
	if hi-lo >= 2 && (ts[hi-1].Text == "*" || ts[hi-1].Text == "_") {
		prefix := strings.TrimSuffix(cfamily.Join(ts[lo:hi-1]), ".")
		if prefix != "" {
			s.Add(observe.KindImport, lo, prefix+".*", "", nil, raw)
		}
		return
	}
	sym := cfamily.Join(ts[lo:hi])
	if sym == "" {
		return
	}
	local := ""
	for k := hi - 1; k >= lo; k-- {
		if ts[k].Kind == 'i' {
			local = ts[k].Text
			break
		}
	}
	s.Add(observe.KindImport, lo, sym, "", nil, raw)
	if local != "" && local != "_" {
		s.Aliases[local] = sym
	}
}

func parseBraceItem(s *cfamily.Source, prefix string, lo, hi int, raw string) {
	if lo >= hi {
		return
	}
	ts := s.Tokens
	if hi-lo == 1 && (ts[lo].Text == "*" || ts[lo].Text == "_") {
		s.Add(observe.KindImport, lo, prefix+".*", "", nil, raw)
		return
	}
	if hi-lo >= 4 && ts[lo].Kind == 'i' && ts[lo+1].Text == "=" && ts[lo+2].Text == ">" && ts[lo+3].Kind == 'i' {
		orig, alias := ts[lo].Text, ts[lo+3].Text
		if alias == "_" {
			return
		}
		sym := prefix + "." + orig
		s.Add(observe.KindImport, lo, sym, alias, nil, raw)
		s.Aliases[alias] = sym
		return
	}
	if hi-lo >= 3 && ts[lo].Kind == 'i' && ts[lo+1].Text == "as" && ts[lo+2].Kind == 'i' {
		orig, alias := ts[lo].Text, ts[lo+2].Text
		if alias == "_" {
			return
		}
		sym := prefix + "." + orig
		s.Add(observe.KindImport, lo, sym, alias, nil, raw)
		s.Aliases[alias] = sym
		return
	}
	if hi-lo == 1 && ts[lo].Kind == 'i' {
		orig := ts[lo].Text
		sym := prefix + "." + orig
		s.Add(observe.KindImport, lo, sym, "", nil, raw)
		s.Aliases[orig] = sym
	}
}

func findConstDecl(ts []cfamily.Token, i int) (nameAt, eqAt int) {
	line := ts[i].Line
	j := i + 1
	if j < len(ts) && ts[j].Kind == 'i' && (ts[j].Text == "val" || ts[j].Text == "var") {
		j++
	}
	if j < len(ts) && ts[j].Kind == 'i' && ts[j].Line == line {
		nameAt = j
	}
	for k := j + 1; k < len(ts) && ts[k].Line == line; k++ {
		if ts[k].Text == ";" {
			return 0, 0
		}
		if ts[k].Text == "=" && (k+1 >= len(ts) || (ts[k+1].Text != "=" && ts[k+1].Text != ">")) {
			return nameAt, k
		}
	}
	return 0, 0
}

func valueEndLine(ts []cfamily.Token, start int) int {
	depth := 0
	for i := start; i < len(ts); i++ {
		x := ts[i].Text
		if depth == 0 && (x == ";" || x == "," || x == ")" || x == "}" || x == "]") {
			return i
		}
		if i > start && depth == 0 && ts[i].Line > ts[i-1].Line && x != "." && ts[i-1].Text != "." && ts[i-1].Text != "+" {
			return i
		}
		switch x {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		}
	}
	return len(ts)
}
