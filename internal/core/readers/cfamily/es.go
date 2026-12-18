package cfamily

import (
	"context"
	"strings"

	"encrypinv/internal/core/observe"
)

// ESOptions configures language-specific syntax differences in ReadES.
type ESOptions struct {
	// TypeImports omits TypeScript type-only imports (import type ...).
	TypeImports bool
	// ArrowBeforeObject treats "{" immediately after "=>" as an object literal.
	ArrowBeforeObject bool
	// SkipOverloads skips function/method overload declarations ending in ";".
	SkipOverloads bool
}

// ReadES reads ECMAScript-family files (JavaScript, TypeScript) into observations.
func ReadES(ctx context.Context, f observe.File, opts ESOptions) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := New(f, nil)
	s.ObjectProperties = true
	ts := s.Tokens
	skip := ESImports(s, opts.TypeImports)
	RequireImports(s, skip)
	var braces []bool
	inObject := false
	for i, t := range ts {
		if t.Text == "{" {
			object := i > 0 && (ts[i-1].Text == "=" || ts[i-1].Text == "(" || ts[i-1].Text == "," || ts[i-1].Text == "return" || (opts.ArrowBeforeObject && ts[i-1].Text == "=>"))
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
			end := ValueEnd(ts, i+3)
			s.Define(ts[i+1].Text, ts[i+3:end], i+1)
		}
		if t.Kind != 'i' {
			continue
		}
		if inObject && i+2 < len(ts) && ts[i+1].Text == ":" {
			end := ValueEnd(ts, i+2)
			if end > i+2 {
				value := strings.TrimSpace(Join(ts[i+2 : end]))
				if a := s.Argument(ts[i+2 : end]); a.Resolved != "" {
					value = a.Resolved
				}
				s.Add(observe.KindConfigKey, i, t.Text, value, nil, s.Raw(i, end-1))
			}
		}
		if i > 1 && ts[i-1].Text == "." && i+2 < len(ts) && ts[i+1].Text == "=" {
			end := ValueEnd(ts, i+2)
			if end > i+2 {
				name := ts[i-2].Text + "." + t.Text
				s.Add(observe.KindConfigKey, i, name, Join(ts[i+2:end]), nil, s.Raw(i, end-1))
			}
		}
		if opts.SkipOverloads && i+1 < len(ts) && ts[i+1].Text == "(" {
			close := Match(ts, i+1, "(", ")")
			if close >= 0 {
				after := close + 1
				if after < len(ts) && ts[after].Text == ":" {
					for after < len(ts) && ts[after].Text != ";" && ts[after].Text != "{" && ts[after].Text != "=" {
						after++
					}
					if after < len(ts) && ts[after].Text == ";" {
						skip[i] = true
					}
				}
			}
		}
	}
	s.Definitions(FirstIdent)
	s.Assignments()
	s.TrackObjectValues()
	if err := s.Calls(ctx, skip); err != nil {
		return nil, err
	}
	return s.Finish(), nil
}
