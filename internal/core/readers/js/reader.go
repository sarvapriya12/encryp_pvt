package js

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
	s.ObjectProperties = true
	ts := s.Tokens
	skip := cfamily.ESImports(s, false)
	cfamily.RequireImports(s, skip)
	var braces []bool
	inObject := false
	for i, t := range ts {
		if t.Text == "{" {
			object := i > 0 && (ts[i-1].Text == "=" || ts[i-1].Text == "(" || ts[i-1].Text == "," || ts[i-1].Text == "return" || ts[i-1].Text == "=>")
			braces = append(braces, inObject)
			if object {
				inObject = true
			}
		}
		if t.Text == "}" && len(braces) > 0 {
			inObject = braces[len(braces)-1]
			braces = braces[:len(braces)-1]
		}
		if t.Text == "const" && i+3 < len(ts) && ts[i+1].Kind == 'i' && ts[i+2].Text == "=" {
			end := cfamily.ValueEnd(ts, i+3)
			s.Define(ts[i+1].Text, ts[i+3:end], i+1)
		}
		if t.Kind != 'i' {
			continue
		}
		if inObject && i+2 < len(ts) && ts[i+1].Text == ":" {
			end := cfamily.ValueEnd(ts, i+2)
			if end > i+2 {
				value := strings.TrimSpace(cfamily.Join(ts[i+2 : end]))
				if a := s.Argument(ts[i+2 : end]); a.Resolved != "" {
					value = a.Resolved
				}
				s.Add(observe.KindConfigKey, i, t.Text, value, nil, s.Raw(i, end-1))
			}
		}
		if i > 1 && ts[i-1].Text == "." && i+2 < len(ts) && ts[i+1].Text == "=" {
			end := cfamily.ValueEnd(ts, i+2)
			if end > i+2 {
				name := ts[i-2].Text + "." + t.Text
				s.Add(observe.KindConfigKey, i, name, cfamily.Join(ts[i+2:end]), nil, s.Raw(i, end-1))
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
