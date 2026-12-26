package ts

import (
	"context"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/cfamily"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	return cfamily.ReadES(ctx, f, cfamily.ESOptions{TypeImports: true, SkipOverloads: true})
}
