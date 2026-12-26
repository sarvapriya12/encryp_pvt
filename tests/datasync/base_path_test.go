package datasync_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"encrypinv/internal/datasync"
)

// The download host may serve the files under a path (https://encrypp.com/oss)
// and not only at the root of a host. This host answers only at the exact path
// it was given and refuses double slashes, so a bad join fails here.
func pathHost(t *testing.T, prefix string, files map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "//") {
			http.Error(w, "double slash", http.StatusBadRequest)
			return
		}
		name, ok := strings.CutPrefix(r.URL.Path, prefix+"/")
		body, found := files[name]
		if !ok || !found {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetcherWorksWhenTheBaseAddressHasAPath(t *testing.T) {
	t.Parallel()
	archive := []byte("archive bytes")
	sum := sha256.Sum256(archive)
	files := map[string][]byte{
		"release.json":               []byte(`{"v":1}`),
		"manifest.json":              []byte(`{"m":1}`),
		"encrypp_linux_amd64.tar.gz": archive,
		"bundle 1.json":              []byte(`{"b":1}`), // a name with a space must be escaped, not broken
	}
	cases := []struct{ name, prefix, base string }{
		{"path", "/oss", "/oss"},
		{"path with a trailing slash", "/oss", "/oss/"},
		{"data folder under a path", "/oss/data", "/oss/data"},
		{"no path", "", ""},
		{"only a slash", "", "/"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := pathHost(t, c.prefix, files)
			f, err := datasync.NewFetcher(srv.URL + c.base)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if got, err := f.Manifest(ctx); err != nil || string(got) != `{"m":1}` {
				t.Fatalf("Manifest = %q, %v", got, err)
			}
			if got, err := f.Document(ctx, "release.json", 1<<20); err != nil || string(got) != `{"v":1}` {
				t.Fatalf("Document = %q, %v", got, err)
			}
			if got, err := f.Document(ctx, "bundle 1.json", 1<<20); err != nil || string(got) != `{"b":1}` {
				t.Fatalf("Document with a space = %q, %v", got, err)
			}
			if got, err := f.File(ctx, "encrypp_linux_amd64.tar.gz", int64(len(archive)), hex.EncodeToString(sum[:]), nil); err != nil || string(got) != string(archive) {
				t.Fatalf("File = %q, %v", got, err)
			}
		})
	}
}

func TestFetcherRefusesAFileThatIsNotUnderTheGivenPath(t *testing.T) {
	t.Parallel()
	srv := pathHost(t, "/oss", map[string][]byte{"release.json": []byte(`{}`)})
	f, err := datasync.NewFetcher(srv.URL) // the files are under /oss, the base address forgot it
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Document(context.Background(), "release.json", 1<<20); err == nil {
		t.Fatal("a missing path must be an error, not an empty answer")
	}
}
