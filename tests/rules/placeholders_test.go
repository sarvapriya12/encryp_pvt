package rules_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The feedback endpoint and the GitHub Discussions link are placeholders until
// the maintainer supplies real ones. They belong in config (internal/feedback/config.json)
// and documents, never in Go logic, so replacing them is a data change.
func TestPlaceholderURLsAreNotHardCodedInGo(t *testing.T) {
	root := moduleRoot(t)
	for _, dir := range []string{"internal", "main.go"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
				return nil
			}
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				t.Errorf("read %s: %v", p, rerr)
				return nil
			}
			for _, needle := range []string{"feedback.example.invalid", "OWNER/REPO"} {
				if strings.Contains(string(b), needle) {
					rel, _ := filepath.Rel(root, p)
					t.Errorf("%s hard-codes the placeholder %q; keep it in internal/feedback/config.json", filepath.ToSlash(rel), needle)
				}
			}
			return nil
		})
	}
}
