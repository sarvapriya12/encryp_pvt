// Package ruby reads Ruby source files into observations using the C-family
// token reader. Scope resolution chains (::) join naturally with method calls.
// Calls written without parentheses stay unobserved, so scanned Ruby files
// retain partial coverage.
package ruby

import (
	"context"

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
	rubyFunctions(s)
	skip := map[int]bool{}
	cfamily.RequireImports(s, skip)
	for i, t := range ts {
		if t.Kind == 'i' && (t.Text == "require" || t.Text == "require_relative") && i+1 < len(ts) && ts[i+1].Kind == 's' {
			s.Add(observe.KindImport, i, ts[i+1].Value, "", nil, s.Raw(i, i+1))
		}
		if t.Kind == 'i' && len(t.Text) > 0 && t.Text[0] >= 'A' && t.Text[0] <= 'Z' &&
			(i == 0 || ts[i-1].Line < t.Line || ts[i-1].Text == ";" || ts[i-1].Text == "{") &&
			i+2 < len(ts) && ts[i+1].Text == "=" && ts[i+2].Text != "=" && ts[i+2].Text != ">" {
			end := stmtValueEnd(ts, i+2)
			if end > i+2 {
				s.Define(t.Text, ts[i+2:end], i)
			}
		}
		if t.Kind == 'i' && i > 0 && ts[i-1].Text == "." && i+2 < len(ts) && ts[i+1].Text == "=" && ts[i+2].Text != "=" && ts[i+2].Text != ">" {
			end := stmtValueEnd(ts, i+2)
			if end > i+2 {
				s.Add(observe.KindConfigKey, i, t.Text, cfamily.Join(ts[i+2:end]), nil, s.Raw(i, end-1))
			}
		}
		if t.Kind == 'i' && i+2 < len(ts) && ts[i+1].Text == ":" && ts[i+2].Text != ":" && (i == 0 || ts[i-1].Text == "," || ts[i-1].Text == "{" || ts[i-1].Text == "(" || ts[i-1].Line < t.Line) {
			end := cfamily.ValueEnd(ts, i+2)
			if end > i+2 {
				s.Add(observe.KindConfigKey, i, t.Text, cfamily.Join(ts[i+2:end]), nil, s.Raw(i, end-1))
			}
		}
	}
	s.Assignments()
	if err := s.Calls(ctx, skip); err != nil {
		return nil, err
	}
	return s.Finish(), nil
}

type rubyDef struct {
	name, open, close, end, indent int
}

// rubyFunctions marks the body of each "def name(...)" up to its "end". A token
// reader cannot pair every "end" with its opener, so the closing one is the
// first that starts a line in the column where the line of the "def" starts, as
// formatted Ruby writes it. A def without such an end stays top-level code.
func rubyFunctions(s *cfamily.Source) {
	ts := s.Tokens
	var open, closed []rubyDef
	indent := 0
	for i, t := range ts {
		first := i == 0 || ts[i-1].Line < t.Line
		if first {
			indent = t.Col
		}
		if t.Kind != 'i' {
			continue
		}
		switch {
		case t.Text == "end" && first:
			for len(open) > 0 && open[len(open)-1].indent > t.Col {
				open = open[:len(open)-1]
			}
			if n := len(open); n > 0 && open[n-1].indent == t.Col {
				d := open[n-1]
				d.end = i
				closed = append(closed, d)
				open = open[:n-1]
			}
		case t.Text == "def" && (i == 0 || ts[i-1].Text != "."):
			name := i + 1
			if name+2 < len(ts) && ts[name+1].Text == "." {
				name += 2 // def self.name
			}
			if name+1 >= len(ts) || ts[name].Kind != 'i' || ts[name+1].Text != "(" {
				continue
			}
			end := cfamily.Match(ts, name+1, "(", ")")
			if end < 0 || (end+1 < len(ts) && ts[end+1].Text == "=") {
				continue // no parameter list, or an endless method
			}
			open = append(open, rubyDef{name: name, open: name + 1, close: end, indent: indent})
		}
	}
	counts := map[string]int{}
	for _, d := range closed {
		counts[ts[d.name].Text]++
	}
	for _, d := range closed {
		s.MarkFunction(d.name, d.open, d.close, d.end, counts[ts[d.name].Text] == 1)
	}
}

func stmtValueEnd(ts []cfamily.Token, start int) int {
	end := start
	for depth := 0; end < len(ts) && end-start <= maxStmtValueTokens; end++ {
		x := ts[end].Text
		if depth == 0 && (x == ";" || x == "," || x == ")" || x == "}" || x == "]") {
			break
		}
		if end > start && depth == 0 && ts[end].Line > ts[end-1].Line && x != "." && ts[end-1].Text != "." && ts[end-1].Text != "+" {
			break
		}
		switch x {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		}
	}
	return end
}
