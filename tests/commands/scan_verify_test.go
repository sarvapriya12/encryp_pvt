package commands_test

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/commands"
)

func verifyRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := commands.Run(context.Background(), args, &commands.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut,
		Getenv: func(string) string { return "" },
	})
	return code, out.String(), errOut.String()
}

func TestScanEvidenceFlags(t *testing.T) {
	t.Parallel()
	evidence := filepath.Join("..", "core", "testdata", "evidence")
	sources := filepath.Join(evidence, "sources")
	code, out, errOut := verifyRun(t, "scan", sources, "--format", "json", "--evidence-dir", filepath.Join(evidence, "valid"))
	if code != 0 || !strings.Contains(errOut, "evidence:") || !strings.Contains(out, "findings/v1") {
		t.Fatalf("valid evidence: code %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	code, out, errOut = verifyRun(t, "scan", sources, "--format", "json", "--evidence-dir", filepath.Join(evidence, "rejected"))
	if code != 0 || !strings.Contains(errOut, "evidence ignored") || strings.Contains(out, `"verified"`) {
		t.Fatalf("rejected evidence: code %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	for _, args := range [][]string{
		{"scan", sources, "--evidence-dir", filepath.Join(t.TempDir(), "missing")},
		{"scan", sources, "--verify-with", filepath.Join(t.TempDir(), "missing")},
	} {
		if code, _, errOut := verifyRun(t, args...); code != 2 {
			t.Errorf("%v: code %d, want 2\n%s", args[2:], code, errOut)
		}
	}
}
