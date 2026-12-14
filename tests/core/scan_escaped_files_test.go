package core_test

import (
	"context"
	"strings"
	"testing"

	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

// These fixtures exercise routing, parsing, binding and coverage together.
// The negative examples are important: a generic text search would report them.
func TestEscapedExecutableFilesAndExistingReaders(t *testing.T) {
	dir := scanengTree(t, map[string]string{
		"session.ftl":      "<!doctype html>\n<script>\ncrypto.subtle.digest('SHA-384', data);\n</script>\n",
		"load.js.tpl":      "%{ for x in xs }\nMath.random();\n%{ endfor }\n",
		"Dockerfile.fips":  "FROM scratch\nRUN sha256sum -c checksums.txt\n",
		"regular.js":       "Math.random();\n",
		"regular.svelte":   "<script>Math.random();</script>\n",
		"sample.md":        "<script>crypto.subtle.digest('SHA-384', data)</script>\n",
		"plain.ftl":        "<html>SHA-384 is mentioned without a script</html>\n",
		"routing.hbs":      "{{hash tab=\"settings\"}}\n",
		"large.js":         strings.Repeat(" ", 1<<20) + "\nMath.random();\n",
		"digests.lua":      "-- math.random() is a comment\nlocal example = 'math.random()'\nif math.random() < chance then end\n",
		"session-flow.ftl": "<script>\nasync function checkState(sessionState) {\n  return hashString(sessionState);\n}\nasync function hashString(str) {\n  return sha384Digest(str);\n}\nasync function sha384Digest(data) {\n  return crypto.subtle.digest('SHA-384', data);\n}\n</script>\n",
		"late.ftl":         strings.Repeat(" ", 8192) + "\n<script>Math.random();</script>\n",
	})
	res, err := scan.Run(context.Background(), dir, scanbindLoad(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatal(err)
	}
	covered := map[string]string{}
	for _, f := range res.Document.CoverageFiles {
		covered[f.File] = f.Status + ":" + f.Reason
	}
	for file, want := range map[string]string{
		"session.ftl":      "partial:embedded-script-only",
		"load.js.tpl":      "partial:template-syntax-only",
		"Dockerfile.fips":  "read:",
		"regular.js":       "read:",
		"regular.svelte":   "partial:embedded-script-only",
		"large.js":         "read:",
		"digests.lua":      "partial:lexical-calls-only",
		"session-flow.ftl": "partial:embedded-script-only",
		"late.ftl":         "partial:embedded-script-only",
	} {
		if got := covered[file]; got != want {
			t.Errorf("%s coverage = %q, want %q", file, got, want)
		}
	}
	want := map[string]int{"session.ftl": 3, "load.js.tpl": 2, "Dockerfile.fips": 2, "regular.js": 1, "regular.svelte": 1, "large.js": 2, "digests.lua": 3, "session-flow.ftl": 9, "late.ftl": 2}
	for _, f := range res.Document.Findings {
		if line, ok := want[f.File]; ok && f.Line == line {
			delete(want, f.File)
		}
		if f.File == "sample.md" || f.File == "plain.ftl" || f.File == "routing.hbs" {
			t.Errorf("prose/template helper became an operation: %+v", f)
		}
		if f.File == "digests.lua" && f.Line != 3 {
			t.Errorf("Lua comment/string became an operation: %+v", f)
		}
		if f.File == "session-flow.ftl" && (f.Triage != "review" || f.TriageReason != "security-purpose-call-chain") {
			t.Errorf("session digest triage = %s/%s", f.Triage, f.TriageReason)
		}
		if f.File == "session.ftl" && f.Triage != "background" {
			t.Errorf("unconnected digest triage = %s", f.Triage)
		}
	}
	for file, line := range want {
		t.Errorf("missing finding at %s:%d", file, line)
	}
	// The CLI's explicit -1 must follow the same unlimited path as the default.
	unlimited, err := scan.Run(context.Background(), dir, scanbindLoad(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff, MaxFileSize: -1}})
	if err != nil {
		t.Fatal(err)
	}
	foundLarge := false
	for _, f := range unlimited.Document.Findings {
		foundLarge = foundLarge || f.File == "large.js" && f.Line == 2
	}
	if !foundLarge {
		t.Error("explicit -1 skipped the large source file")
	}
}
