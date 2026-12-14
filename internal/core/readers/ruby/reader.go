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
	skip := map[int]bool{}
	cfamily.RequireImports(s, skip)
	for i, t := range ts {
		if t.Kind == 'i' && (t.Text == "require" || t.Text == "require_relative") && i+1 < len(ts) && ts[i+1].Kind == 's' {
			s.Add(observe.KindImport, i, ts[i+1].Value, "", nil, s.Raw(i, i+1))
		}
	}
	s.Assignments()
	if err := s.Calls(ctx, skip); err != nil {
		return nil, err
	}
	return s.Finish(), nil
}
