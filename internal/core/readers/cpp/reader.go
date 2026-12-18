package cpp

import (
	"context"
	"strings"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/cfamily"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

func typeEnd(ts []cfamily.Token, i int) int {
	end := i + 1
	for end < len(ts) {
		if ts[end].Text == ":" && end+2 < len(ts) && ts[end+1].Text == ":" && ts[end+2].Kind == 'i' {
			end += 3
			continue
		}
		if ts[end].Text == "<" {
			if close := cfamily.Match(ts, end, "<", ">"); close >= 0 {
				end = close + 1
				continue
			}
		}
		break
	}
	return end
}

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := cfamily.New(f, cfamily.MaskDisabled(f.Content))
	ts := s.Tokens
	li := lines.NewLineIndex(f.Content)
	skip := map[int]bool{}
	declarations := map[int]bool{}
	if cfamily.IsHeader(f.Path) {
		declarations = cfamily.CDeclarationCalls(ts)
	}
	for i, t := range ts {
		if t.Text == "#" && i+1 < len(ts) && ts[i+1].Text == "include" && ts[i+1].Line == t.Line {
			raw := string(li.Text(t.Line))
			if a := strings.IndexAny(raw, "<\""); a >= 0 {
				rest := raw[a+1:]
				if b := strings.IndexAny(rest, ">\""); b >= 0 {
					s.Add(observe.KindImport, i, rest[:b], "", nil, raw)
				}
			}
		}
		if t.Text == "#" && i+3 < len(ts) && ts[i+1].Text == "define" && ts[i+2].Kind == 'i' {
			end := i + 3
			for end < len(ts) && ts[end].Line == t.Line {
				end++
			}
			if end > i+3 && !s.Define(ts[i+2].Text, ts[i+3:end], i+2) {
				s.Add(observe.KindConstant, i+2, ts[i+2].Text, "", nil, string(li.Text(t.Line)))
			}
		}
		if t.Text == "const" {
			end := i + 1
			for end < len(ts) && ts[end].Text != "=" && ts[end].Text != ";" && ts[end].Line == t.Line {
				end++
			}
			if end < len(ts) && ts[end].Text == "=" && end > i+1 {
				nameAt := end - 1
				for nameAt > i && ts[nameAt].Kind != 'i' {
					nameAt--
				}
				vEnd := end + 1
				for vEnd < len(ts) && ts[vEnd].Text != ";" && ts[vEnd].Line == t.Line {
					vEnd++
				}
				if nameAt > i {
					s.Define(ts[nameAt].Text, ts[end+1:vEnd], nameAt)
				}
			}
		}
		if t.Kind != 'i' || i > 0 && ts[i-1].Text == ":" {
			continue
		}
		if i > 0 && ts[i-1].Text != ";" && ts[i-1].Text != "{" && ts[i-1].Text != "}" && ts[i-1].Line == t.Line {
			continue
		}
		end := typeEnd(ts, i)
		if end >= len(ts) || ts[end].Kind != 'i' || end == i+1 && ts[i].Text == "auto" {
			continue
		}
		variable := end
		if declarations[variable] {
			continue
		}
		after := end + 1
		if after >= len(ts) {
			continue
		}
		sym := cfamily.Join(ts[i:end])
		var typeArgs []observe.Arg
		for k := i; k < end; k++ {
			if ts[k].Text == "<" {
				if close := cfamily.Match(ts, k, "<", ">"); close > k+1 && close < end {
					typeArgs = append(typeArgs, observe.Arg{Kind: observe.ArgIdentifier, Name: "type", Value: cfamily.Join(ts[k+1 : close])})
					k = close
				}
			}
		}
		if ts[after].Text == ";" {
			s.Add(observe.KindCall, i, sym, "", typeArgs, s.Raw(i, after))
		} else if ts[after].Text == "(" {
			close := cfamily.Match(ts, after, "(", ")")
			if close >= 0 && close+1 < len(ts) && ts[close+1].Text == ";" {
				args := append(typeArgs, s.Arguments(ts[after+1:close])...)
				s.Add(observe.KindCall, i, sym, "", args, s.Raw(i, close))
				skip[variable] = true
			}
		}
	}
	s.Definitions(cfamily.LastIdent)
	s.Assignments()
	for i := range declarations {
		skip[i] = true
	}
	if err := s.Calls(ctx, skip); err != nil {
		return nil, err
	}
	return s.Finish(), nil
}
