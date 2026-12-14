// Package jvmlike reads Kotlin, Scala and Groovy source files into
// observations. It uses the C-family token reader and emits observations using
// the file's own language; scan.Run remaps them to "java" so Java's JCA and
// BouncyCastle bindings apply without duplicating data.
package jvmlike

import (
	"context"
	"strings"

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
	for i := 0; i < len(ts); i++ {
		t := ts[i]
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
					s.Define(ts[nameAt].Text, ts[eqAt+1:vEnd], nameAt)
				}
			}
		}
	}
	s.Assignments()
	s.Definitions(cfamily.FirstIdent)
	if err := s.Calls(ctx, skip); err != nil {
		return nil, err
	}
	return s.Finish(), nil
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
