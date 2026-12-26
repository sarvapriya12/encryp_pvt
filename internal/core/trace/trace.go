// Package trace supplies aliases for the standard-library-only observation
// model's bounded source paths.
package trace

import "encrypinv/internal/core/observe"

// MaxSteps bounds report size even for a cyclic or unusually wide program.
const MaxSteps = observe.MaxTraceSteps

// Step is one source location on a supporting path, ordered from origin to use.
type Step = observe.TraceStep

// Append copies bounded paths and removes only adjacent duplicate steps.
func Append(base []Step, more ...Step) []Step { return observe.AppendTrace(base, more...) }
