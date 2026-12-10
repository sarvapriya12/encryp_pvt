package core_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The weakness package knows how a program passes a value around, never which
// algorithms exist. These directories hold no algorithm word in an identifier
// or string literal (comments are exempt), like the observe package.
func TestResolveHoldsNoAlgorithmKnowledge(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{"resolve", "suppress", "config"} {
		files, err := filepath.Glob(filepath.Join("..", "..", "internal", "core", dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no sources in %s (%v)", dir, err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			src, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range observeScanForAlgorithmWords(filepath.Base(name), src) {
				t.Errorf("algorithm knowledge in %s: %s", dir, f)
			}
		}
	}
}

func TestResolveDoesNotImportTheKnowledgeBase(t *testing.T) {
	t.Parallel()
	files, _ := filepath.Glob(filepath.Join("..", "..", "internal", "core", "resolve", "*.go"))
	for _, name := range files {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), `"encrypinv/internal/core/knowledge"`) {
			t.Errorf("%s imports the knowledge base: sinks come in through resolve.Sinks", filepath.Base(name))
		}
	}
}
