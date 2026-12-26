package core_test

import (
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/resolve"
)

type emptySummarySinks struct{}

func (emptySummarySinks) Reads(string, string, ...string) []resolve.ArgRead { return nil }

func TestWrapperSummaryRetainsOnlyCallsThatCanPassAParameter(t *testing.T) {
	obs := []observe.Observation{
		{Kind: observe.KindDefinition, Lang: "python", File: "app.py", Line: 1, Symbol: "wrap", Function: "wrap", Args: []observe.Arg{{Value: "value"}}},
		{Kind: observe.KindCall, Lang: "python", File: "app.py", Line: 2, Symbol: "irrelevant", Function: "wrap", Args: []observe.Arg{{Kind: observe.ArgLiteral, Value: "literal"}}},
		{Kind: observe.KindCall, Lang: "python", File: "app.py", Line: 3, Symbol: "candidate", Function: "wrap", Args: []observe.Arg{{Kind: observe.ArgIdentifier, Value: "value"}}},
	}
	summary := resolve.Summarize("app.py", "python", obs, emptySummarySinks{})
	if len(summary.Defs) != 1 || len(summary.Defs[0].Calls) != 1 || summary.Defs[0].Calls[0].Line != 3 {
		t.Fatalf("retained calls: %+v", summary.Defs)
	}
}
