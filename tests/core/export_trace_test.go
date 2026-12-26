package core_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"encrypinv/internal/core/export"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
)

func TestSARIFCarriesSourcePath(t *testing.T) {
	t.Parallel()
	doc := finding.Document{Schema: finding.SchemaVersion, Findings: []finding.Finding{{
		Rule: "test.hash", File: "app.py", Line: 3, Status: finding.StatusResolved,
		Algorithm: "SHA-256", TraceStatus: "supporting", Trace: []observe.TraceStep{
			{File: "config.py", Line: 1, Kind: "constant", Symbol: "ALGORITHM"},
			{File: "app.py", Line: 3, Kind: "call", Symbol: "hashlib.new"},
		},
	}}}
	var out bytes.Buffer
	if _, err := export.SARIF(&out, doc, "test"); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	runs := parsed["runs"].([]any)
	result := runs[0].(map[string]any)["results"].([]any)[0].(map[string]any)
	if result["properties"].(map[string]any)["encrypp-inv:traceStatus"] != "supporting" {
		t.Errorf("trace status missing: %+v", result["properties"])
	}
	flows := result["codeFlows"].([]any)
	steps := flows[0].(map[string]any)["threadFlows"].([]any)[0].(map[string]any)["locations"].([]any)
	if len(steps) != 2 {
		t.Fatalf("code flow locations: %+v", steps)
	}
	first := steps[0].(map[string]any)["location"].(map[string]any)["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"]
	if first != "config.py" {
		t.Errorf("first path location = %v", first)
	}
}
