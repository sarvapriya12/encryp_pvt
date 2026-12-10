package core_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

// Stage 08 helpers: scan a fixture tree with the real readers and the embedded
// knowledge base, and look at the findings at a place.

var (
	resolveKBOnce sync.Once
	resolveKBVal  *knowledge.KB
	resolveKBErr  error
)

func resolveKB(t testing.TB) *knowledge.KB {
	t.Helper()
	resolveKBOnce.Do(func() { resolveKBVal, resolveKBErr = knowledge.Load(data.Knowledge()) })
	if resolveKBErr != nil {
		t.Fatalf("knowledge.Load: %v", resolveKBErr)
	}
	return resolveKBVal
}

// resolveFixture returns the path of a directory under testdata/weakness.
func resolveFixture(name string) string {
	return filepath.Join("testdata", "weakness", filepath.FromSlash(name))
}

// resolveTree writes files into a fresh temp directory and returns it.
func resolveTree(t *testing.T, files map[string]string) string {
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

// resolveScan scans dir with the default readers. The library fallback and
// the signals stay off unless the test turns them on, so each test sees only
// the findings it is about.
func resolveScan(t *testing.T, dir string, opts scan.Options) *scan.Result {
	t.Helper()
	opts.Walk.Git = walk.GitOff
	opts.NoSignals = true
	res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatal(err)
	}
	return res
}

// resolveAt returns the findings of file at line.
func resolveAt(res *scan.Result, file string, line int) []finding.Finding {
	var out []finding.Finding
	for _, f := range res.Document.Findings {
		if f.File == file && f.Line == line {
			out = append(out, f)
		}
	}
	return out
}

// resolveOne returns the only finding at the place or fails.
func resolveOne(t *testing.T, res *scan.Result, file string, line int) finding.Finding {
	t.Helper()
	fs := resolveAt(res, file, line)
	if len(fs) != 1 {
		t.Fatalf("%s:%d: %d findings, want 1: %+v", file, line, len(fs), fs)
	}
	return fs[0]
}

func resolveWant(t *testing.T, f finding.Finding, status, algorithm string, detail ...string) {
	t.Helper()
	if f.Status != status || f.Algorithm != algorithm {
		t.Errorf("%s:%d: status %q algorithm %q, want %q %q (detail %q)", f.File, f.Line, f.Status, f.Algorithm, status, algorithm, f.Detail)
	}
	for _, d := range detail {
		if !strings.Contains(f.Detail, d) {
			t.Errorf("%s:%d: detail %q does not contain %q", f.File, f.Line, f.Detail, d)
		}
	}
}

func resolveCandidates(f finding.Finding) []string {
	var out []string
	for _, c := range f.Candidates {
		out = append(out, c.Algorithm)
	}
	return out
}
