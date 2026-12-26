package commands_test

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tablesFixture(t *testing.T) string {
	return scanCmdDir(t, map[string]string{
		"app.py":     "import hashlib\nh = hashlib.sha1(b'x')\n",
		"=cmd(1).py": "import hashlib\nh = hashlib.md5(b'x')\n",
	})
}

func TestScanCSVHasHeaderAndRows(t *testing.T) {
	r := scanCmdRun(t, tablesFixture(t), "--format", "csv")
	rows, err := csv.NewReader(strings.NewReader(r.stdout)).ReadAll()
	if err != nil {
		t.Fatalf("not valid CSV: %v\n%s", err, r.stdout)
	}
	if len(rows) < 2 || rows[0][0] != "triage" || rows[0][1] != "file" {
		t.Fatalf("header missing: %v", rows)
	}
	for _, row := range rows {
		if len(row) != len(rows[0]) {
			t.Fatalf("ragged row %v", row)
		}
		if strings.HasPrefix(row[1], "=") {
			t.Fatalf("a file name that starts with = was left bare: %q", row[1])
		}
	}
}

func TestScanMarkdownSummaryAndTables(t *testing.T) {
	r := scanCmdRun(t, tablesFixture(t), "--format", "md")
	for _, want := range []string{"# Encrypp scan report", "- Found: **", "## Review", "## Background inventory", "| Location | Status | Finding |"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("markdown lacks %q:\n%s", want, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "<script") {
		t.Errorf("markdown let markup through")
	}
}

func TestScanExtraReportsAreWrittenTogether(t *testing.T) {
	dir := tablesFixture(t)
	out := t.TempDir()
	csvPath, mdPath := filepath.Join(out, "r.csv"), filepath.Join(out, "r.md")
	r := scanCmdRun(t, dir, "--format", "json", "--output", filepath.Join(out, "r.json"), "--csv-report", csvPath, "--md-report", mdPath)
	if r.code != 0 && r.code != 1 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	for _, p := range []string{csvPath, mdPath} {
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			t.Fatalf("%s not written: %v", p, err)
		}
	}
}

func TestScanTablesAreDeterministic(t *testing.T) {
	dir := tablesFixture(t)
	for _, f := range []string{"csv", "md"} {
		a, b := scanCmdRun(t, dir, "--format", f), scanCmdRun(t, dir, "--format", f)
		if a.stdout != b.stdout {
			t.Errorf("%s output differs between runs", f)
		}
	}
}
