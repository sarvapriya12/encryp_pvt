package datasync_test

import (
	"crypto/ed25519"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/datasync"
)

// All keys in these tests are made here, at test time. No key is stored anywhere.
func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := datasync.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

var testNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// clock is an injected, adjustable clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: testNow} }
func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// baselineTree copies the embedded knowledge data into memory.
func baselineTree(t testing.TB) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	src := data.Knowledge()
	err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		out[p] = &fstest.MapFile{Data: b}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// relock rewrites LOCK.json so the tree validates again after an edit.
func relock(t testing.TB, tree fstest.MapFS) {
	t.Helper()
	l, err := knowledge.BuildLock(tree)
	if err != nil {
		t.Fatal(err)
	}
	tree["LOCK.json"] = &fstest.MapFile{Data: l.Encode()}
}

// treeRev returns a valid, locked tree that differs from the baseline by rev
// trailing newlines in signals.json (so every rev has a different hash).
func treeRev(t testing.TB, rev int) fstest.MapFS {
	t.Helper()
	tree := baselineTree(t)
	old := string(tree["signals.json"].Data)
	tree["signals.json"] = &fstest.MapFile{Data: []byte(old + strings.Repeat("\n", rev))}
	relock(t, tree)
	return tree
}

type pkg struct {
	Manifest []byte
	Bundle   []byte
	M        datasync.Manifest
}

// makePkg builds and signs a package from a valid tree. mutate edits the
// manifest before signing.
func makePkg(t testing.TB, tree fstest.MapFS, version string, sk ed25519.PrivateKey, mutate func(*datasync.Manifest)) pkg {
	t.Helper()
	bundle, err := datasync.BuildBundle(tree)
	if err != nil {
		t.Fatal(err)
	}
	return signPkg(t, bundle, version, sk, mutate)
}

// signPkg signs an arbitrary bundle (used for bundles BuildBundle would refuse).
func signPkg(t testing.TB, bundle []byte, version string, sk ed25519.PrivateKey, mutate func(*datasync.Manifest)) pkg {
	t.Helper()
	m := datasync.Manifest{
		Version: version, IssuedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(60 * 24 * time.Hour),
		SchemaVersion: knowledge.SchemaVersion, Severity: datasync.SeverityNormal, Summary: "test data",
		Bundle: datasync.BundleRef{Name: "knowledge-" + version + ".json", SHA256: datasync.BundleHash(bundle), Size: int64(len(bundle))},
	}
	if mutate != nil {
		mutate(&m)
	}
	raw, err := datasync.SignManifest(m, datasync.Signer{Label: "primary", Key: sk})
	if err != nil {
		t.Fatal(err)
	}
	return pkg{Manifest: raw, Bundle: bundle, M: m}
}

func newStore(t testing.TB, clk *clock, keys ...ed25519.PublicKey) *datasync.Store {
	t.Helper()
	return datasync.NewStore(datasync.Options{
		Dir: t.TempDir(), Baseline: data.Knowledge(), BaselineVersion: "2026.12.0",
		Keys: keys, ToolVersion: "1.0.0", Now: clk.Now,
	})
}

// server is a data host: a TLS httptest server whose files can be swapped.
type server struct {
	*httptest.Server
	mu       sync.Mutex
	files    map[string][]byte
	requests int
	lastHdr  http.Header
	lastURL  string
	handler  http.HandlerFunc // optional override
}

func newServer(t testing.TB) *server {
	t.Helper()
	s := &server{files: map[string][]byte{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests++
		s.lastHdr = r.Header.Clone()
		s.lastURL = r.URL.String()
		h := s.handler
		body, ok := s.files[strings.TrimPrefix(r.URL.Path, "/")]
		s.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) publish(p pkg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files["manifest.json"] = p.Manifest
	s.files[p.M.Bundle.Name] = p.Bundle
}

func (s *server) set(name string, b []byte) {
	s.mu.Lock()
	s.files[name] = b
	s.mu.Unlock()
}

func (s *server) setHandler(h http.HandlerFunc) {
	s.mu.Lock()
	s.handler = h
	s.mu.Unlock()
}

func (s *server) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

func (s *server) fetcher() *datasync.Fetcher {
	return &datasync.Fetcher{BaseURL: s.URL, HTTP: s.Client(), Timeout: 5 * time.Second}
}

// newPlainServer is a plain-http server, the target of a hostile redirect.
func newPlainServer(body []byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
}
