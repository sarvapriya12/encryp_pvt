package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
)

func TestFindingTraceFollowsAssignmentAndWrapperCalls(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"app.py": `import hashlib
def inner(algorithm, data):
    return hashlib.new(algorithm, data)
def outer(algorithm, data):
    return inner(algorithm, data)
def run():
    name = 'md5'
    return outer(name, b'x')
`})
	f := resolveOne(t, resolveScan(t, dir, scan.Options{}), "app.py", 8)
	if f.Algorithm != "MD5" || f.Status != "resolved" {
		t.Fatalf("finding: %+v", f)
	}
	want := []struct {
		line int
		kind string
	}{{7, "assignment"}, {8, "wrapper-call"}, {5, "wrapper-call"}, {3, "crypto-call"}}
	if len(f.Trace) != len(want) {
		t.Fatalf("trace = %+v, want %v", f.Trace, want)
	}
	for i, step := range f.Trace {
		if step.File != "app.py" || step.Line != want[i].line || step.Kind != want[i].kind || !step.Valid() {
			t.Errorf("trace[%d] = %+v, want line %d kind %s", i, step, want[i].line, want[i].kind)
		}
		if strings.Contains(strings.ToLower(step.Symbol), "md5") {
			t.Errorf("source value leaked into trace: %+v", step)
		}
	}
}

func TestCoverageMarksRejectedReaderObservationAsPartial(t *testing.T) {
	dir := scanengTree(t, map[string]string{"app/INVALID.go": "crypto/md5.Sum\nINVALID\n"})
	res := scanengRun(t, dir, observe.Readers{"go": scanengReader()}, scan.Options{})
	if len(res.Document.CoverageFiles) != 1 || len(res.Document.Coverage) != 1 {
		t.Fatalf("coverage files=%+v gaps=%+v", res.Document.CoverageFiles, res.Document.Coverage)
	}
	file := res.Document.CoverageFiles[0]
	if file.Status != "partial" || file.Reason != scan.SkipPartialReader || file.InvalidObservations != 1 || file.Observations < 1 {
		t.Errorf("coverage file: %+v", file)
	}
	if res.Document.Coverage[0].Reason != scan.SkipPartialReader {
		t.Errorf("gap: %+v", res.Document.Coverage[0])
	}
}

func TestFindingTraceUsesTheReportPathPrefix(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"a.py": "import hashlib\nname = 'md5'\nhashlib.new(name)\n"})
	f := resolveOne(t, resolveScan(t, dir, scan.Options{PathPrefix: "product"}), "product/a.py", 3)
	if f.TraceStatus != "supporting" || len(f.Trace) < 2 {
		t.Fatalf("trace: status=%q steps=%+v", f.TraceStatus, f.Trace)
	}
	for _, step := range f.Trace {
		if step.File != f.File {
			t.Errorf("trace step path %q differs from finding %q", step.File, f.File)
		}
	}
}

func TestDependencyDeclarationStaysASeparateLead(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"requirements.txt": "cryptography==48.0.1\n"})
	res := resolveScan(t, dir, scan.Options{})
	for _, f := range res.Document.Findings {
		if f.Rule == "mention.dependency" {
			t.Fatalf("dependency declaration emitted as operation: %+v", f)
		}
	}
	if len(res.Document.Leads) == 0 {
		t.Fatal("dependency lead missing")
	}
}

func TestHTMLScriptIsReadButUnparsedMarkupIsAVisibleGap(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"app.html": "<button onclick=\"crypto.randomUUID()\">go</button>\n<script>\nconst crypto = require('crypto');\ncrypto.createHash('sha256');\n</script>\n"})
	res := resolveScan(t, dir, scan.Options{})
	if len(res.Document.CoverageFiles) != 1 || len(res.Document.Coverage) != 1 {
		t.Fatalf("coverage files=%+v gaps=%+v", res.Document.CoverageFiles, res.Document.Coverage)
	}
	file := res.Document.CoverageFiles[0]
	if file.Status != "partial" || file.Reason != scan.SkipEmbeddedOnly || res.Document.Coverage[0].Reason != scan.SkipEmbeddedOnly {
		t.Fatalf("coverage file=%+v gap=%+v", file, res.Document.Coverage[0])
	}
	found := false
	for _, f := range res.Document.Findings {
		if f.Line == 1 {
			t.Fatalf("inline handler was incorrectly treated as parsed: %+v", f)
		}
		if f.Line == 4 && f.Algorithm == "SHA-256" {
			found = true
		}
	}
	if !found {
		t.Fatalf("script hash missing: %+v", res.Document.Findings)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatalf("document invalid: %v", err)
	}
}
