package observe

import (
	"path"
	"strings"
)

// MaxTraceSteps bounds report size, including a final truncation marker.
const MaxTraceSteps = 32

// TraceStep is one source location on a supporting path. It contains no value.
type TraceStep struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Kind   string `json:"kind"`
	Symbol string `json:"symbol,omitempty"`
}

// Valid keeps paths repo-relative and source-located.
func (s TraceStep) Valid() bool {
	return s.File != "" && !strings.HasPrefix(s.File, "/") &&
		!(len(s.File) > 1 && s.File[1] == ':') && !strings.Contains(s.File, `\`) &&
		path.Clean(s.File) == s.File && s.File != ".." && !strings.HasPrefix(s.File, "../") &&
		s.Line > 0 && s.Kind != ""
}

// AppendTrace copies bounded paths and removes only adjacent duplicates.
// The last slot becomes a marker when the path cannot fit.
func AppendTrace(base []TraceStep, more ...TraceStep) []TraceStep {
	if len(more) == 0 {
		return base
	}
	out := append([]TraceStep(nil), base...)
	for _, s := range more {
		if !s.Valid() {
			continue
		}
		if len(out) > 0 && out[len(out)-1] == s {
			continue
		}
		if len(out) >= MaxTraceSteps {
			out[MaxTraceSteps-1] = TraceStep{File: s.File, Line: s.Line, Kind: "truncated"}
			break
		}
		out = append(out, s)
	}
	return out
}
