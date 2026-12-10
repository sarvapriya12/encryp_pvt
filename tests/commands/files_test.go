package commands_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/commands"
)

type filesOut struct {
	code        int
	stdout, err string
}

func filesRun(t *testing.T, args ...string) filesOut {
	t.Helper()
	var out, errb bytes.Buffer
	env := &commands.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		Getenv: func(string) string { return "" },
	}
	code := commands.Run(context.Background(), args, env)
	return filesOut{code, out.String(), errb.String()}
}

func filesTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for p, c := range map[string]string{
		"app/main.go":        "package main\n",
		"app/main_test.go":   "package main\n",
		"vendor/lib/x.py":    "x = 1\n",
		"pom.xml":            "<project/>",
		"keys/k.pem":         "-----BEGIN PUBLIC KEY-----\n",
		"blob.bin":           "a\x00b",
		".gitignore":         "ignored.txt\n",
		"ignored.txt":        "x",
		"docs/readme.md":     "# x\n",
		"config/settings.ml": "x",
	} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestFilesJSON(t *testing.T) {
	root := filesTree(t)
	r := filesRun(t, "files", root, "--json", "--no-git")
	if r.code != commands.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	var got struct {
		Files []struct {
			Path, Lang, Kind, Context string
			Size                      int64
			SkipReason                string `json:"skip_reason"`
		}
		Stats struct {
			Source  string
			Files   int
			Skipped map[string]int
		}
		Warnings []string
	}
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, r.stdout)
	}
	by := map[string]int{}
	for i, f := range got.Files {
		by[f.Path] = i
	}
	check := func(p, lang, kind, ctx, skip string) {
		t.Helper()
		i, ok := by[p]
		if !ok {
			t.Fatalf("%s not listed in %v", p, by)
		}
		f := got.Files[i]
		if f.Lang != lang || f.Kind != kind || f.Context != ctx || f.SkipReason != skip {
			t.Errorf("%s = %+v", p, f)
		}
	}
	check("app/main.go", "go", "source", "normal", "")
	check("app/main_test.go", "go", "source", "test", "")
	check("vendor/lib/x.py", "python", "source", "vendored", "")
	check("pom.xml", "xml", "manifest", "normal", "")
	check("keys/k.pem", "pem", "key", "normal", "")
	check("blob.bin", "unknown", "other", "normal", "binary")
	if _, ok := by["ignored.txt"]; ok {
		t.Error("ignored.txt should be ignored")
	}
	if got.Stats.Source != "walk" || got.Stats.Skipped["binary"] != 1 || got.Stats.Files != len(got.Files) {
		t.Errorf("stats = %+v", got.Stats)
	}
	if strings.Contains(r.stdout, filepath.ToSlash(root)) || strings.Contains(r.stdout, root) {
		t.Error("JSON output must not contain the absolute root path")
	}
	if strings.Contains(r.stdout, `\\`) {
		t.Error("paths must use forward slashes")
	}
}

func TestFilesTextOutput(t *testing.T) {
	root := filesTree(t)
	r := filesRun(t, "files", root, "--no-git")
	if r.code != commands.ExitOK || r.err != "" {
		t.Fatalf("exit %d err %q", r.code, r.err)
	}
	if !strings.HasPrefix(r.stdout, "PATH") || !strings.Contains(r.stdout, "vendor/lib/x.py") || !strings.Contains(r.stdout, "vendored") {
		t.Errorf("unexpected output:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, "files (source: walk); skipped: binary=1") {
		t.Errorf("summary missing:\n%s", r.stdout)
	}
	if strings.Contains(r.stdout, root) {
		t.Error("text output must not contain the absolute root path")
	}
}

func TestFilesDeterministicAcrossWorkersAndRuns(t *testing.T) {
	root := filesTree(t)
	var first string
	for _, args := range [][]string{
		{"files", root, "--json", "--workers", "1"},
		{"files", root, "--json", "--workers", "8"},
		{"files", "--workers=3", root, "--json"},
		{"files", root, "--json"},
	} {
		r := filesRun(t, args...)
		if r.code != 0 {
			t.Fatalf("%v: exit %d %s", args, r.code, r.err)
		}
		if first == "" {
			first = r.stdout
		} else if r.stdout != first {
			t.Fatalf("%v: output differs", args)
		}
	}
}

func TestFilesNoIgnoreAndMaxSize(t *testing.T) {
	root := filesTree(t)
	r := filesRun(t, "files", root, "--json", "--no-ignore")
	if !strings.Contains(r.stdout, "ignored.txt") {
		t.Error("--no-ignore should list ignored.txt")
	}
	r = filesRun(t, "files", root, "--json", "--max-size", "5", "--no-git")
	if !strings.Contains(r.stdout, `"too-large"`) {
		t.Errorf("--max-size 5 should skip larger files:\n%s", r.stdout)
	}
}

func TestFilesErrors(t *testing.T) {
	root := filesTree(t)
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"missing path", []string{"files", filepath.Join(root, "nope")}, commands.ExitUsage},
		{"file not directory", []string{"files", filepath.Join(root, "pom.xml")}, commands.ExitUsage},
		{"two paths", []string{"files", root, root}, commands.ExitUsage},
		{"unknown flag", []string{"files", root, "--nope"}, commands.ExitUsage},
		{"negative workers", []string{"files", root, "--workers", "-1"}, commands.ExitUsage},
		{"bad max-size", []string{"files", root, "--max-size", "-5"}, commands.ExitUsage},
		{"help", []string{"files", "--help"}, commands.ExitOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if r := filesRun(t, c.args...); r.code != c.want {
				t.Fatalf("exit %d, want %d (stderr %q)", r.code, c.want, r.err)
			}
		})
	}
}

func TestFilesStdoutIsDataOnly(t *testing.T) {
	root := filesTree(t)
	r := filesRun(t, "files", root, "--json")
	if r.err != "" {
		t.Errorf("stderr should be empty, got %q", r.err)
	}
	if !json.Valid([]byte(r.stdout)) {
		t.Error("stdout must be exactly one JSON document")
	}
}

func TestFilesInterrupted(t *testing.T) {
	root := filesTree(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	env := &commands.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
	if code := commands.Run(ctx, []string{"files", root}, env); code != commands.ExitInterrupt {
		t.Fatalf("exit %d, want 130", code)
	}
}
