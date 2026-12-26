package commands_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/commands"
	"encrypinv/internal/core/finding"
)

func TestScanUnmodeledTextSummaryAndFailOnUnchanged(t *testing.T) {
	dir := scanCmdDir(t, map[string]string{
		"a.py": "import hashlib\nhashlib.foo()\nhashlib.foo()\n",
		"b.py": "hashlib.foo()\n",
	})
	// --fail-on weak must exit 0: unmodeled calls are leads, never findings.
	r := scanCmdRun(t, dir, "--no-signals", "--fail-on", "weak")
	if r.code != commands.ExitOK {
		t.Fatalf("unmodeled calls affected --fail-on: exit=%d stderr=%s stdout=%s", r.code, r.err, r.stdout)
	}
	if !strings.Contains(r.stdout, "unmodeled: 2 call(s)") {
		t.Errorf("text output missing unmodeled summary line:\n%s", r.stdout)
	}
	if strings.Contains(r.stdout, "dependency lead: a.py:2") {
		t.Errorf("unmodeled call printed as dependency lead:\n%s", r.stdout)
	}

	// JSON output has Kind == "unmodeled-call", count == 2, and no Algorithm.
	jr := scanCmdRun(t, dir, "--no-signals", "--format", "json")
	if jr.code != commands.ExitOK {
		t.Fatalf("json exit=%d: %s", jr.code, jr.err)
	}
	doc, err := finding.Decode(strings.NewReader(jr.stdout))
	if err != nil {
		t.Fatal(err)
	}
	var unmod []finding.Lead
	for _, l := range doc.Leads {
		if l.Kind == finding.LeadUnmodeledCall {
			unmod = append(unmod, l)
		}
	}
	if len(unmod) != 1 || unmod[0].Symbol != "hashlib.foo" || unmod[0].Count != 2 || unmod[0].Line != 2 || unmod[0].Algorithm != "" {
		t.Fatalf("unmodeled leads = %+v", unmod)
	}
}

func TestScoreIgnoresLeadsWithoutAlgorithm(t *testing.T) {
	dir := t.TempDir()
	truthDir := filepath.Join(dir, "truth")
	if err := os.MkdirAll(filepath.Join(truthDir, "python"), 0o755); err != nil {
		t.Fatal(err)
	}
	gt := `{"id":"py-1","language":"python","file":"app.py","line":2,"category":"direct","label":"TP","expected":{"algorithm":"MD5"},"context":"security","resolvable":true}` + "\n"
	if err := os.WriteFile(filepath.Join(truthDir, "python", "ground_truth.jsonl"), []byte(gt), 0o644); err != nil {
		t.Fatal(err)
	}
	doc := finding.Document{
		Schema: finding.SchemaVersion,
		Findings: []finding.Finding{
			{Rule: "py-hashlib-md5", File: "python/app.py", Line: 2, Algorithm: "MD5", Status: finding.StatusResolved, Context: "security"},
		},
		Leads: []finding.Lead{
			{File: "python/app.py", Line: 3, Kind: finding.LeadUnmodeledCall, Symbol: "hashlib.foo", Count: 1, Detail: "unmodeled call"},
			{File: "python/app.py", Line: 1, Kind: finding.LeadLibraryImport, Detail: "imports hashlib"},
		},
	}
	var buf bytes.Buffer
	if err := finding.Encode(&buf, doc); err != nil {
		t.Fatal(err)
	}
	findingsPath := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(findingsPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	r := run(t, "score", "--truth", truthDir, "--findings", findingsPath, "--json")
	if r.code != commands.ExitOK {
		t.Fatalf("score exit=%d stderr=%s", r.code, r.err)
	}
	var rep struct {
		Findings struct {
			Total int `json:"total"`
		} `json:"findings"`
		Overall struct {
			TP int `json:"tp"`
			FP int `json:"fp"`
			FN int `json:"fn"`
		} `json:"overall"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Findings.Total != 1 || rep.Overall.TP != 1 || rep.Overall.FP != 0 || rep.Overall.FN != 0 {
		t.Fatalf("leads without Algorithm entered scorer: %+v", rep)
	}
}
