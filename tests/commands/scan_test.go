package commands_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/commands"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
)

func scanCmdDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scanCmdRun(t *testing.T, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	env := &commands.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
	code := commands.Run(context.Background(), append([]string{"scan"}, args...), env)
	return result{code, out.String(), errb.String()}
}

func TestScanUsageErrors(t *testing.T) {
	dir := scanCmdDir(t, map[string]string{"a.txt": "x"})
	cases := map[string][]string{
		"bad format":           {dir, "--format", "xml"},
		"bad fail-on":          {dir, "--fail-on", "everything"},
		"bad composite":        {dir, "--composite", "all"},
		"two paths":            {dir, dir},
		"negative workers":     {dir, "--workers", "-1"},
		"bad max-size":         {dir, "--max-size", "-5"},
		"prefix and rel-to":    {dir, "--path-prefix", "x", "--rel-to", dir},
		"absolute prefix":      {dir, "--path-prefix", "/abs"},
		"dotdot prefix":        {dir, "--path-prefix", "../x"},
		"missing path":         {filepath.Join(dir, "nope")},
		"file instead of dir":  {filepath.Join(dir, "a.txt")},
		"rel-to is not parent": {dir, "--rel-to", scanCmdDir(t, nil)},
		"unknown flag":         {dir, "--nope"},
	}
	for name, args := range cases {
		if r := scanCmdRun(t, args...); r.code != commands.ExitUsage {
			t.Errorf("%s: exit %d, want 2\nstderr: %s", name, r.code, r.err)
		}
	}
}

func TestScanEmptyJSONAndText(t *testing.T) {
	dir := scanCmdDir(t, map[string]string{"notes.txt": "md5 sha1"})
	r := scanCmdRun(t, dir, "--format", "json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	doc, err := finding.Decode(strings.NewReader(r.stdout))
	if err != nil || len(doc.Findings) != 0 {
		t.Fatalf("%v %+v", err, doc)
	}
	r = scanCmdRun(t, dir)
	if r.code != 0 || !strings.Contains(r.stdout, "LOCATION") || !strings.Contains(r.stdout, "files: 1 seen") || !strings.Contains(r.stdout, "findings: 0 total") {
		t.Fatalf("text: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
	if r := scanCmdRun(t, dir, "--format", "json", "--stats"); !strings.Contains(r.err, "findings: 0 total") || strings.Contains(r.stdout, "files:") {
		t.Errorf("--stats goes to stderr only: %+v", r)
	}
}

func TestScanOutputFile(t *testing.T) {
	dir := scanCmdDir(t, map[string]string{"a.go": "package a\n"})
	out := filepath.Join(t.TempDir(), "findings.json")
	r := scanCmdRun(t, dir, "--format", "json", "--output", out)
	if r.code != 0 || r.stdout != "" || !strings.Contains(r.err, "wrote 0 findings") {
		t.Fatalf("%+v", r)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := finding.Decode(f); err != nil {
		t.Fatal(err)
	}
	if r := scanCmdRun(t, dir, "--output", filepath.Join(t.TempDir(), "no", "such", "dir", "x.json")); r.code != commands.ExitRuntime {
		t.Errorf("unwritable output: exit %d", r.code)
	}
}

func TestScanHelp(t *testing.T) {
	r := scanCmdRun(t, "--help")
	if r.code != 0 || !strings.Contains(r.stdout, "--fail-on") || !strings.Contains(r.stdout, "--rel-to") {
		t.Fatalf("%+v", r)
	}
}

// With the real binding data (when it exists) a Go file that calls md5.Sum is
// reported, paths honour --rel-to, and --fail-on follows the entity's facts.
func TestScanWithEmbeddedBindings(t *testing.T) {
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	if len(kb.BindingsFor("go", "crypto/md5", "Sum")) == 0 {
		t.Skip("the embedded knowledge base has no binding for crypto/md5.Sum yet")
	}
	root := scanCmdDir(t, map[string]string{"go/app/a.go": "package app\n\nimport \"crypto/md5\"\n\nfunc h(d []byte) { _ = md5.Sum(d) }\n"})
	sub := filepath.Join(root, "go")
	r := scanCmdRun(t, sub, "--format", "json", "--rel-to", root)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	doc, err := finding.Decode(strings.NewReader(r.stdout))
	if err != nil || len(doc.Findings) == 0 || doc.Findings[0].File != "go/app/a.go" || doc.Findings[0].Algorithm != "MD5" {
		t.Fatalf("%v %+v", err, doc)
	}
	if r := scanCmdRun(t, sub, "--format", "json", "--path-prefix", "x/y"); !strings.Contains(r.stdout, `"x/y/app/a.go"`) {
		t.Errorf("path-prefix: %s", r.stdout)
	}
	if r := scanCmdRun(t, sub, "--fail-on", "weak"); r.code != commands.ExitFindings {
		t.Errorf("--fail-on weak: exit %d (MD5 carries a broken status tag)\n%s", r.code, r.err)
	}
	if r := scanCmdRun(t, sub, "--fail-on", "none"); r.code != 0 {
		t.Errorf("--fail-on none: exit %d", r.code)
	}
	a := scanCmdRun(t, sub, "--format", "json", "--workers", "1")
	b := scanCmdRun(t, sub, "--format", "json", "--workers", "8")
	if a.stdout != b.stdout {
		t.Error("output depends on --workers")
	}
}

func TestScanRelToAcceptsAncestor(t *testing.T) {
	root := scanCmdDir(t, map[string]string{"go/app/a.go": "package app\n"})
	if r := scanCmdRun(t, filepath.Join(root, "go"), "--rel-to", root, "--format", "json"); r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if r := scanCmdRun(t, root, "--rel-to", root, "--format", "json"); r.code != 0 {
		t.Fatalf("same directory: exit %d: %s", r.code, r.err)
	}
}
