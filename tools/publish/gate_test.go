package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gateTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestGateFindsPlaceholdersAndHonoursReasonedExceptions(t *testing.T) {
	g, err := loadGate("")
	if err != nil {
		t.Fatal(err)
	}
	root := gateTree(t, map[string]string{
		"internal/a/config.json":        `{"url":"https://x.example.invalid"}`,
		"internal/feedback/config.json": `{"endpoint":"https://feedback.example.invalid"}`, // allowed by the built-in rules
		"README.md":                     "see https://github.com/OWNER/REPO",
		"other/notes.md":                "OWNER/REPO is fine here: not a shipped file",
	})
	got, err := g.Source.check(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`README.md still contains "OWNER/REPO"`, `internal/a/config.json still contains ".invalid"`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("findings\n got %q\nwant %q", got, want)
	}
}

func TestGateExceptionDoesNotCoverOtherOccurrences(t *testing.T) {
	g, _ := loadGate("")
	root := gateTree(t, map[string]string{
		"internal/feedback/config.json": `{"endpoint":"https://feedback.example.invalid","other":"https://b.invalid"}`,
	})
	got, _ := g.Source.check(root)
	if len(got) != 1 || !strings.Contains(got[0], ".invalid") {
		t.Fatalf("a second .invalid in the same file must still be reported: %q", got)
	}
}

func TestGateSiteRejectsUnfilledMarkers(t *testing.T) {
	g, _ := loadGate("")
	root := gateTree(t, map[string]string{
		"install.sh":  "BASE=__BASE_URL__\n",
		"install.ps1": "$s = '__SIGNERS__'\n",
	})
	got, _ := g.Site.check(root)
	if len(got) != 2 {
		t.Fatalf("both installers carry a marker, got %q", got)
	}
	ok := gateTree(t, map[string]string{"install.sh": "# the guard text *.invalid* is not a marker\n", "install.ps1": "x"})
	if got, _ := g.Site.check(ok); len(got) != 0 {
		t.Fatalf("clean installers were refused: %q", got)
	}
}

func TestGateRulesFileMustExplainEveryException(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rules.json")
	os.WriteFile(p, []byte(`{"source":{"files":["a"],"forbid":["x"],"allow":[{"file":"a","text":"x"}]}}`), 0o644)
	if _, err := loadGate(p); err == nil {
		t.Fatal("an exception without a reason must be refused")
	}
}

func TestGateCanBeReusedWithAnotherRulesFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rules.json")
	os.WriteFile(p, []byte(`{"source":{"files":["docs/*.md"],"forbid":["TODO-LINK"]}}`), 0o644)
	g, err := loadGate(p)
	if err != nil {
		t.Fatal(err)
	}
	root := gateTree(t, map[string]string{"docs/a.md": "see TODO-LINK", "README.md": "OWNER/REPO"})
	got, _ := g.Source.check(root)
	if len(got) != 1 || !strings.Contains(got[0], "docs/a.md") {
		t.Fatalf("got %q", got)
	}
}

// The repository this tool lives in must pass its own gate, otherwise the
// next release would be refused. Exceptions are listed (with reasons) in
// gate_rules.json.
func TestRepositoryPassesItsOwnGate(t *testing.T) {
	g, err := loadGate("")
	if err != nil {
		t.Fatal(err)
	}
	got, err := g.Source.check(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("unfinished placeholders in the repository:\n  %s", strings.Join(got, "\n  "))
	}
}
