package core_test

import (
	"strings"
	"testing"
)

func TestScanViewFiltersTextOnly(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"app.py": `import hashlib

def auth_password_hash(data):
    return hashlib.md5(data)

def cache_key(data):
    return hashlib.sha256(data)
`})
	for _, tc := range []struct {
		view     string
		md5, sha bool
	}{{"all", true, true}, {"review", true, false}, {"background", false, true}} {
		r := suppressRun(t, dir, "--no-signals", "--view", tc.view)
		if r.code != 0 || strings.Contains(r.stdout, "python-hashlib-md5") != tc.md5 || strings.Contains(r.stdout, "python-hashlib-sha256") != tc.sha {
			t.Errorf("view %s: exit=%d output=%s", tc.view, r.code, r.stdout)
		}
	}
	r := suppressRun(t, dir, "--no-signals", "--format", "json", "--view", "review")
	if r.code != 0 || !strings.Contains(r.stdout, `"algorithm": "MD5"`) || !strings.Contains(r.stdout, `"algorithm": "SHA-256"`) {
		t.Errorf("JSON lost background inventory: exit=%d output=%s", r.code, r.stdout)
	}
	traced := suppressRun(t, dir, "--no-signals", "--view", "review", "--show-trace")
	if traced.code != 0 || !strings.Contains(traced.stdout, "TRACE F") || !strings.Contains(traced.stdout, "call hashlib.md5") || strings.Contains(traced.stdout, "call hashlib.sha256") {
		t.Errorf("text trace and view: exit=%d output=%s", traced.code, traced.stdout)
	}
}

func TestCoverageSummaryAndDetailedView(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"app.py": "import hashlib\nhashlib.md5(b'x')\n", "unsupported.swift": "func f() {}\n"})
	compact := suppressRun(t, dir, "--no-signals")
	if compact.code != 0 || !strings.Contains(compact.stdout, "COVERAGE GAPS (1 files): lexical-calls-only 1") || strings.Contains(compact.stdout, "  unsupported.swift (swift)") {
		t.Errorf("compact coverage: exit=%d output=%s", compact.code, compact.stdout)
	}
	detailed := suppressRun(t, dir, "--no-signals", "--show-coverage")
	if detailed.code != 0 || !strings.Contains(detailed.stdout, "  unsupported.swift (swift): lexical-calls-only") {
		t.Errorf("detailed coverage: exit=%d output=%s", detailed.code, detailed.stdout)
	}
}
