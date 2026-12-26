// Package e2e runs the real binary the way a user or a CI job does.
package e2e_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "encryp-e2e")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "encrypp-inv")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-tags", "gotreesitter_no_copyleft", "-o", binary, "encrypinv")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := exec.Command(binary, append([]string{"--offline"}, args...)...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String()
}

func repo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"app/hash.py": "import hashlib\n\ndef auth_password_hash(x):\n    return hashlib.md5(x).hexdigest()\n",
		"clean.py":    "def add(a, b):\n    return a + b\n",
		// A scan reads files; it must never run them.
		"setup.py": "open('EXECUTED', 'w').write('x')\n",
	}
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

func TestScanFormatsAndExitCodes(t *testing.T) {
	t.Parallel()
	dir := repo(t)
	for _, format := range []string{"text", "json", "sarif", "cbom"} {
		code, out, errOut := run(t, "scan", dir, "--format", format)
		if code != 0 || !strings.Contains(out, "MD5") || !strings.Contains(out, "app/hash.py") {
			t.Errorf("%s: code %d\n%s\n%s", format, code, out, errOut)
		}
		if format != "text" && !json.Valid([]byte(out)) {
			t.Errorf("%s: standard output is not one JSON document", format)
		}
		if strings.Contains(out, dir) {
			t.Errorf("%s: output carries an absolute path", format)
		}
	}
	if code, _, _ := run(t, "scan", dir, "--fail-on", "weak"); code != 1 {
		t.Errorf("--fail-on weak: code %d, want 1", code)
	}
	if code, _, _ := run(t, "scan", filepath.Join(dir, "clean.py", "no")); code != 2 {
		t.Errorf("a missing path: code %d, want 2", code)
	}
	if code, _, _ := run(t, "scan", dir, "--format", "xml"); code != 2 {
		t.Errorf("a bad format: code %d, want 2", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "EXECUTED")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the scan ran code from the scanned repository")
	}
}

func TestBaselineAndOutputFile(t *testing.T) {
	t.Parallel()
	dir := repo(t)
	base := filepath.Join(t.TempDir(), "baseline.json")
	if code, _, errOut := run(t, "scan", dir, "--write-baseline", base); code != 0 {
		t.Fatalf("write baseline: %d %s", code, errOut)
	}
	if code, _, errOut := run(t, "scan", dir, "--baseline", base, "--fail-on", "weak"); code != 0 {
		t.Errorf("an accepted finding still fails the run: %d %s", code, errOut)
	}
	report := filepath.Join(t.TempDir(), "r.sarif")
	code, out, _ := run(t, "scan", dir, "--format", "sarif", "--output", report)
	data, err := os.ReadFile(report)
	if code != 0 || out != "" || err != nil || !json.Valid(data) {
		t.Errorf("--output: code %d, stdout %q, err %v", code, out, err)
	}
}

func TestHelpVersionCompletion(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"--help"}, {"version"}, {"help", "scan"}, {"completion", "bash"}, {"completion", "zsh"}, {"completion", "fish"}, {"completion", "powershell"}} {
		if code, out, errOut := run(t, args...); code != 0 || out == "" {
			t.Errorf("%v: code %d %s", args, code, errOut)
		}
	}
	for _, args := range [][]string{{"nope"}, {"completion"}, {"completion", "tcsh"}} {
		if code, _, _ := run(t, args...); code != 2 {
			t.Errorf("%v: code %d, want 2", args, code)
		}
	}
}
