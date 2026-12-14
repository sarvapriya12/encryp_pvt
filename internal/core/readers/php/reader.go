// Package php reads PHP source files into observations. Names after -> or ?->
// are recorded as method calls on their receiver rather than global functions,
// and leading namespace backslashes on calls are stripped.
package php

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
		if t.Kind == 'i' && t.Text == "use" && isStmtStart(ts, i) && i+1 < len(ts) && ts[i+1].Text != "(" {
			end := i + 1
			for end < len(ts) && ts[end].Text != ";" {
				end++
			}
			if end < len(ts) && end > i+1 {
				parseUse(s, i, end)
				for k := i; k <= end; k++ {
					skip[k] = true
				}
			}
			continue
		}
		if t.Kind == 'i' && t.Text == "const" && i+3 < len(ts) && ts[i+1].Kind == 'i' && ts[i+2].Text == "=" {
			end := cfamily.ValueEnd(ts, i+3)
			s.Define(ts[i+1].Text, ts[i+3:end], i+1)
			continue
		}
		if t.Kind == 'i' && isArrowMember(ts, i) {
			skip[i] = true
			if i+1 < len(ts) && ts[i+1].Text == "(" {
				if close := cfamily.Match(ts, i+1, "(", ")"); close > i+1 {
					sym, rawStart := arrowCallSymbol(ts, i)
					if sym != "" {
						sym = strings.TrimPrefix(sym, `\`)
						args := s.Arguments(ts[i+2 : close])
						s.Add(observe.KindCall, i, s.Qualified(sym), "", args, s.Raw(rawStart, close))
					}
				}
			}
		}
	}
	s.Definitions(cfamily.FirstIdent)
	s.Assignments()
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
	return prev.Line < ts[i].Line || prev.Text == ";" || prev.Text == "{" || prev.Text == "}" || prev.Text == "?>"
}

func isArrowMember(ts []cfamily.Token, i int) bool {
	return i >= 2 && ts[i-2].Text == "-" && ts[i-1].Text == ">"
}

func arrowPrev(ts []cfamily.Token, i int) int {
	if !isArrowMember(ts, i) {
		return -1
	}
	p := i - 3
	if p >= 0 && ts[p].Text == "?" {
		p--
	}
	return p
}

func arrowCallSymbol(ts []cfamily.Token, i int) (string, int) {
	parts := []string{ts[i].Text}
	rawStart := i
	cur := i
	for {
		p := arrowPrev(ts, cur)
		if p < 0 {
			break
		}
		if ts[p].Text == ")" {
			parts = append([]string{"()"}, parts...)
			rawStart = cur
			break
		}
		if ts[p].Kind != 'i' {
			break
		}
		parts = append([]string{ts[p].Text}, parts...)
		rawStart = p
		cur = p
	}
	if len(parts) < 2 {
		return "", i
	}
	return strings.Join(parts, "."), rawStart
}

func parseUse(s *cfamily.Source, lo, semi int) {
	ts := s.Tokens
	start := lo + 1
	if start < semi && (ts[start].Text == "function" || ts[start].Text == "const") {
		start++
	}
	for start < semi && ts[start].Text == `\` {
		start++
	}
	alias := ""
	stop := semi
	for k := start; k < semi; k++ {
		if ts[k].Kind == 'i' && ts[k].Text == "as" && k+1 < semi && ts[k+1].Kind == 'i' {
			alias = ts[k+1].Text
			stop = k
			break
		}
	}
	var segs []string
	for k := start; k < stop; k++ {
		if ts[k].Kind == 'i' {
			segs = append(segs, ts[k].Text)
		}
	}
	if len(segs) == 0 {
		return
	}
	sym := strings.Join(segs, ".")
	local := alias
	if local == "" {
		local = segs[len(segs)-1]
	}
	s.Add(observe.KindImport, lo, sym, alias, nil, s.Raw(lo, semi))
	if local != "" {
		s.Aliases[local] = sym
	}
}
