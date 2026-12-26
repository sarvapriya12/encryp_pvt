package gitscan_test

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"encrypinv/internal/gitscan"
)

func base64Of(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// fakeCloner returns a Cloner whose git is this test binary acting as git.
func fakeCloner(t *testing.T, sources ...gitscan.CredentialSource) (*gitscan.Cloner, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITSCAN_FAKE_GIT", "1")
	clones := filepath.Join(t.TempDir(), "clones")
	return &gitscan.Cloner{ClonesDir: clones, GitPath: exe, Sources: sources}, clones
}

func entries(t *testing.T, dir string) int {
	t.Helper()
	e, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return len(e)
}
