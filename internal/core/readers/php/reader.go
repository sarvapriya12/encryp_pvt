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
		if t.Kind == 'i' && (t.Text == "require" || t.Text == "require_once" || t.Text == "include" || t.Text == "include_once") {
			at := i + 1
			if at < len(ts) && ts[at].Text == "(" {
				at++
			}
			if at+2 < len(ts) && ts[at].Text == "__DIR__" && ts[at+1].Text == "." && ts[at+2].Kind == 's' {
				// __DIR__ is the folder of this file, so the path is relative to it.
				s.Add(observe.KindImport, i, "./"+strings.TrimPrefix(ts[at+2].Value, "/"), "", nil, s.Raw(i, at+2))
				skip[i] = true
			} else if i+1 < len(ts) && ts[i+1].Kind == 's' {
				s.Add(observe.KindImport, i, ts[i+1].Value, "", nil, s.Raw(i, i+1))
			} else if i+3 < len(ts) && ts[i+1].Text == "(" && ts[i+2].Kind == 's' && ts[i+3].Text == ")" {
				s.Add(observe.KindImport, i, ts[i+2].Value, "", nil, s.Raw(i, i+3))
				skip[i] = true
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
	obs := s.Finish()
	expandAssocArgs(s, obs)
	return obs, nil
}

// expandAssocArgs extracts "key" => value pairs from PHP array-literal call
// arguments into named observe.Arg entries so bindings and signals can address
// associative options by key name. It reads the unclipped call tokens directly.
func expandAssocArgs(s *cfamily.Source, obs []observe.Observation) {
	ts := s.Tokens
	type pos struct{ line, col int }
	byPos := make(map[pos]int, len(ts))
	for i, t := range ts {
		p := pos{t.Line, t.Col}
		if _, exists := byPos[p]; !exists {
			byPos[p] = i
		}
	}
	for oi := range obs {
		o := &obs[oi]
		if o.Kind != observe.KindCall {
			continue
		}
		idx, ok := byPos[pos{o.Line, o.Col}]
		if !ok {
			continue
		}
		lp := -1
		for k := idx; k < len(ts) && k < idx+32; k++ {
			if ts[k].Text == "(" {
				lp = k
				break
			}
			if ts[k].Text == ";" || ts[k].Text == "{" || ts[k].Text == "}" {
				break
			}
		}
		if lp < 0 {
			continue
		}
		rp := cfamily.Match(ts, lp, "(", ")")
		if rp <= lp+1 {
			continue
		}
		var extra []observe.Arg
		splitTopLevelCommas(ts[lp+1:rp], func(arg []cfamily.Token) {
			inner, ok := phpArrayTokens(arg)
			if !ok {
				return
			}
			splitTopLevelCommas(inner, func(part []cfamily.Token) {
				if len(part) < 3 {
					return
				}
				key := ""
				switch {
				case part[0].Kind == 's' && part[0].Value != "":
					key = part[0].Value
				case part[0].Kind == 'i' && !strings.HasPrefix(part[0].Text, "$"):
					key = part[0].Text
				default:
					return
				}
				valStart := -1
				if part[1].Text == "=>" {
					valStart = 2
				} else if len(part) >= 4 && part[1].Text == "=" && part[2].Text == ">" {
					valStart = 3
				}
				if valStart < 0 || valStart >= len(part) {
					return
				}
				na := s.Argument(part[valStart:])
				na.Name = key
				extra = append(extra, na)
			})
		})
		if len(extra) > 0 {
			o.Args = append(o.Args, extra...)
		}
	}
}

func phpArrayTokens(ts []cfamily.Token) ([]cfamily.Token, bool) {
	if len(ts) >= 2 && ts[0].Text == "[" && ts[len(ts)-1].Text == "]" {
		return ts[1 : len(ts)-1], true
	}
	if len(ts) >= 3 && ts[0].Kind == 'i' && strings.EqualFold(ts[0].Text, "array") && ts[1].Text == "(" && ts[len(ts)-1].Text == ")" {
		return ts[2 : len(ts)-1], true
	}
	return nil, false
}

func splitTopLevelCommas(ts []cfamily.Token, fn func([]cfamily.Token)) {
	start, par, brace, bracket := 0, 0, 0, 0
	for i, t := range ts {
		if t.Text == "," && par == 0 && brace == 0 && bracket == 0 {
			if i > start {
				fn(ts[start:i])
			}
			start = i + 1
			continue
		}
		switch t.Text {
		case "(":
			par++
		case ")":
			par--
		case "{":
			brace++
		case "}":
			brace--
		case "[":
			bracket++
		case "]":
			bracket--
		}
	}
	if start < len(ts) {
		fn(ts[start:])
	}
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
