package core_test

import (
	"context"
	"slices"
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
)

// A requirement without a pinned version is still a dependency.
func TestRequirementsLineForms(t *testing.T) {
	t.Parallel()
	body := "pycrypto\ncryptography[ssh]>=3.0  # pinned low\nbcrypt ; python_version>'3'\n-r other.txt\nhttps://example.invalid/x.tar.gz\n"
	obs, err := scan.DefaultReaders().Read(context.Background(), observe.File{Path: "requirements.txt", Lang: "manifest", Content: []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, o := range obs {
		if o.Kind == observe.KindDependency {
			names = append(names, o.Symbol)
		}
	}
	if want := []string{"pycrypto", "cryptography", "bcrypt"}; !slices.Equal(names, want) {
		t.Fatalf("dependencies = %q, want %q", names, want)
	}
}
