package commands_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnresolvedView(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.json")
	fixture, err := os.ReadFile(filepath.Join("testdata", "unresolved.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, fixture, 0600); err != nil {
		t.Fatal(err)
	}
	text := run(t, "unresolved", path)
	if text.code != 0 || text.stdout != "2\ta\ta.c:2\tnot known\n1\tb\tb.c:3\tmissing\n1\tc\tc.c:4\t\n" {
		t.Fatalf("text: %+v", text)
	}
	got := run(t, "unresolved", "--format", "json", path)
	if got.code != 0 {
		t.Fatalf("json: %+v", got)
	}
	var doc struct {
		Groups []struct {
			Rule  string
			Count int
			First string
		}
	}
	if err := json.Unmarshal([]byte(got.stdout), &doc); err != nil || len(doc.Groups) != 3 || doc.Groups[0].Rule != "a" || doc.Groups[0].Count != 2 || doc.Groups[0].First != "a.c:2" {
		t.Fatalf("json: %v %+v", err, doc)
	}
	if bad := run(t, "unresolved", path, "--format", "xml"); bad.code != 2 || !strings.Contains(bad.err, "--format") {
		t.Fatalf("invalid format: %+v", bad)
	}
}
