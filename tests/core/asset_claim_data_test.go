package core_test

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/pem"
	"encrypinv/internal/core/scan"
)

// A decoded key's wording is knowledge data. Editing that wording changes
// the assembled claim without changing the reader or scanner code.
func TestAssetClaimDetailFromData(t *testing.T) {
	fake := fstest.MapFS{}
	if err := fs.WalkDir(data.Knowledge(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		b, err := fs.ReadFile(data.Knowledge(), name)
		if err != nil {
			return err
		}
		fake[name] = &fstest.MapFile{Data: b}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const original = "key type and parameters parsed from DER"
	const replacement = "key type decoded by test"
	readerData := fake["readers.json"]
	if !bytes.Contains(readerData.Data, []byte(original)) {
		t.Fatal("asset claim wording missing from readers.json")
	}
	readerData.Data = bytes.Replace(readerData.Data, []byte(original), []byte(replacement), 1)
	kb, err := knowledge.Load(fake)
	if err != nil {
		t.Fatal(err)
	}
	root := os.Getenv("ENCRYP_TEST_REPOS")
	if root == "" {
		t.Skip("ENCRYP_TEST_REPOS is required")
	}
	key, err := os.ReadFile(filepath.Join(root, "pem", "rsa2048_public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := pem.Reader{}.Read(context.Background(), observe.File{Path: "rsa2048_public.pem", Lang: "pem", Content: key})
	if err != nil {
		t.Fatal(err)
	}
	findings := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{}).MatchFile(obs, "normal")
	if len(findings) != 1 || !strings.Contains(findings[0].Detail, replacement) {
		t.Fatalf("claim wording did not follow data: %+v", findings)
	}
	delete(fake, "readers.json")
	fallback, err := knowledge.Load(fake)
	if err != nil {
		t.Fatal(err)
	}
	findings = scan.NewEngine(scan.NewIndex(fallback), scan.MatchOptions{}).MatchFile(obs, "normal")
	if len(findings) != 1 || !strings.Contains(findings[0].Detail, original) {
		t.Fatalf("small knowledge set lost default claim wording: %+v", findings)
	}
}
