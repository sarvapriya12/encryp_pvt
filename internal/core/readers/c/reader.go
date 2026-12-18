package c

import (
	"context"
	"strings"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/cfamily"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := cfamily.New(f, cfamily.MaskDisabled(f.Content))
	ts := s.Tokens
	li := lines.NewLineIndex(f.Content)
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
		if t.Text == "#" && i+3 < len(ts) && ts[i+1].Text == "define" && ts[i+2].Kind == 'i' && ts[i+2].Line == t.Line {
			end := i + 3
			for end < len(ts) && ts[end].Line == t.Line {
				end++
			}
			name := ts[i+2].Text
			value := ts[i+3 : end]
			if len(value) > 0 {
				if !s.Define(name, value, i+2) {
					s.Add(observe.KindConstant, i+2, name, "", nil, string(li.Text(t.Line)))
				}
			}
		}
		if t.Text == "const" {
			end := i + 1
			for end < len(ts) && ts[end].Text != "=" && ts[end].Text != ";" && ts[end].Line == t.Line {
				end++
			}
			if end < len(ts) && ts[end].Text == "=" && end > i+1 {
				name := ""
				nameAt := end - 1
				for nameAt > i {
					if ts[nameAt].Kind == 'i' {
						name = ts[nameAt].Text
						break
					}
					nameAt--
				}
				valueEnd := end + 1
				for valueEnd < len(ts) && ts[valueEnd].Text != ";" && ts[valueEnd].Line == t.Line {
					valueEnd++
				}
				if name != "" {
					s.Define(name, ts[end+1:valueEnd], nameAt)
				}
			}
		}
	}
	s.Definitions(cfamily.LastIdent)
	s.Assignments()
	var skip map[int]bool
	if cfamily.IsHeader(f.Path) {
		skip = cfamily.CDeclarationCalls(ts)
	}
	if err := s.Calls(ctx, skip); err != nil {
		return nil, err
	}
	return s.Finish(), nil
}
