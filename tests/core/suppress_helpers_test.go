package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"encrypinv/internal/commands"
	"encrypinv/internal/core/finding"
)

// suppressRun runs "encrypp-inv scan <args>" in process.
type suppressResult struct {
	code        int
	stdout, err string
}

func suppressRun(t *testing.T, args ...string) suppressResult {
	t.Helper()
	var out, errb bytes.Buffer
	env := &commands.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
	code := commands.Run(context.Background(), append([]string{"scan"}, args...), env)
	return suppressResult{code, out.String(), errb.String()}
}

// suppressFindings runs a JSON scan and returns its findings and exit code.
func suppressFindings(t *testing.T, args ...string) ([]finding.Finding, suppressResult) {
	t.Helper()
	r := suppressRun(t, append(args, "--format", "json", "--no-signals", "--no-libraries")...)
	var doc finding.Document
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatalf("not JSON (exit %d): %v\nstdout: %s\nstderr: %s", r.code, err, r.stdout, r.err)
	}
	if err := doc.Validate(); err != nil {
		t.Fatalf("document invalid: %v", err)
	}
	return doc.Findings, r
}

func suppressByLine(fs []finding.Finding, file string, line int) (finding.Finding, bool) {
	for _, f := range fs {
		if f.File == file && f.Line == line {
			return f, true
		}
	}
	return finding.Finding{}, false
}

const suppressPy = `import hashlib


def a(d):
    return hashlib.md5(d)  # encrypp-inv:ignore python-hashlib-md5 -- legacy checksum, not security


def b(d):
    # encrypp-inv:ignore python-hashlib-* -- the line above the call
    return hashlib.sha1(d)


def c(d):
    return hashlib.md5(d)  # encrypp-inv:ignore python-hashlib-md5


def d(x):
    return hashlib.md5(x)
`
