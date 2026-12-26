package datasync_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/datasync"
)

func mustInstall(t *testing.T, st *datasync.Store, p pkg) {
	t.Helper()
	if _, err := st.Install(p.Manifest, p.Bundle); err != nil {
		t.Fatal(err)
	}
}

// stateBytes snapshots the cache so a test can prove a rejection changed nothing.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(dir, p)
			out[rel] = string(b)
		}
		return nil
	})
	return out
}

func sameSnapshot(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestBaselineIsTheFallback(t *testing.T) {
	t.Parallel()
	st := newStore(t, newClock())
	l := st.Load()
	if l.Source != datasync.SourceBaseline || l.Version != "2026.12.0" {
		t.Fatalf("loaded %+v", l)
	}
	if err := datasync.ValidateData(l.FS); err != nil {
		t.Fatalf("the embedded baseline does not validate: %v", err)
	}
	if _, err := knowledge.Load(l.FS); err != nil {
		t.Fatal(err)
	}
	if rep := st.VerifyInstalled(); len(rep.Problems) != 0 || rep.Source != datasync.SourceBaseline {
		t.Fatalf("verify: %+v", rep)
	}
}

func TestInstallActivatesAndKeepsPrevious(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	clk := newClock()
	st := newStore(t, clk, pub)
	p1 := makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil)
	p2 := makePkg(t, treeRev(t, 2), "2026.12.2", sk, nil)
	p3 := makePkg(t, treeRev(t, 3), "2026.12.3", sk, nil)

	mustInstall(t, st, p1)
	l := st.Load()
	if l.Source != datasync.SourceCache || l.Version != "2026.12.1" || l.Manifest == nil {
		t.Fatalf("after first install: %+v", l)
	}
	if got, _ := fs.ReadFile(l.FS, "signals.json"); !bytes.HasSuffix(got, []byte("\n")) {
		t.Fatal("the data in use is not the installed bundle")
	}
	if a, p := st.Versions(); a != "2026.12.1" || p != "" {
		t.Fatalf("versions = %q %q", a, p)
	}

	mustInstall(t, st, p2)
	if a, p := st.Versions(); a != "2026.12.2" || p != "2026.12.1" {
		t.Fatalf("versions = %q %q; the previous version must be kept", a, p)
	}
	mustInstall(t, st, p3)
	if a, p := st.Versions(); a != "2026.12.3" || p != "2026.12.2" {
		t.Fatalf("versions = %q %q", a, p)
	}
	entries, _ := os.ReadDir(filepath.Join(st.Dir(), "bundles"))
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "2026.12.2,2026.12.3" {
		t.Fatalf("cache holds %v, want only the active and the previous version", names)
	}
	left, _ := filepath.Glob(filepath.Join(st.Dir(), "staging-*"))
	if len(left) != 0 {
		t.Fatalf("staging directories left behind: %v", left)
	}
	if rep := st.VerifyInstalled(); len(rep.Problems) != 0 {
		t.Fatalf("verify: %+v", rep)
	}
}

// Every attack and mistake in the acceptance list, each proved to change nothing.
func TestInstallRejectsAndChangesNothing(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	_, strangerSk := newKey(t)
	clk := newClock()
	st := newStore(t, clk, pub)
	mustInstall(t, st, makePkg(t, treeRev(t, 5), "2026.12.5", sk, nil))
	before := snapshot(t, st.Dir())

	good := makePkg(t, treeRev(t, 6), "2026.12.6", sk, nil)
	other := makePkg(t, treeRev(t, 7), "2026.12.7", sk, nil)

	tamperedManifest := bytes.Replace(good.Manifest, []byte(`"payload": "`), []byte(`"payload": "A`), 1)
	flippedBundle := append([]byte(nil), good.Bundle...)
	flippedBundle[len(flippedBundle)/3] ^= 0x20

	// A signed bundle whose files do not match their own lock file.
	badLockTree := treeRev(t, 8)
	badLockTree["signals.json"].Data = append(badLockTree["signals.json"].Data, '\n') // LOCK.json not refreshed
	badLock := rawBundleFromTree(badLockTree)
	// A signed bundle carrying a script.
	withScript := treeRev(t, 9)
	withScript["install.sh"] = withScript["signals.json"]
	script := rawBundleFromTree(withScript)
	// A signed bundle with a traversal path.
	traversal := rawBundle(1, rawFile{"../../evil.json", "{}"})

	cases := []struct {
		name     string
		manifest []byte
		bundle   []byte
		want     error
	}{
		{"tampered manifest", tamperedManifest, good.Bundle, nil},
		{"tampered bundle", good.Manifest, flippedBundle, datasync.ErrBundle},
		{"mix and match (valid manifest, other valid bundle)", good.Manifest, other.Bundle, datasync.ErrBundle},
		{"older version", makePkg(t, treeRev(t, 4), "2026.12.4", sk, nil).Manifest, good.Bundle, datasync.ErrRollback},
		{"older than the baseline", makePkg(t, treeRev(t, 4), "2026.11.9", sk, nil).Manifest, good.Bundle, datasync.ErrRollback},
		{"expired manifest", makePkg(t, treeRev(t, 6), "2026.12.6", sk, func(m *datasync.Manifest) {
			m.IssuedAt, m.ExpiresAt = testNow.Add(-48*time.Hour), testNow.Add(-time.Hour)
		}).Manifest, good.Bundle, datasync.ErrExpired},
		{"wrong key", makePkg(t, treeRev(t, 6), "2026.12.6", strangerSk, nil).Manifest, good.Bundle, datasync.ErrSignature},
		{"data fails its lock file", signPkg(t, badLock, "2026.12.8", sk, nil).Manifest, badLock, datasync.ErrBundle},
		{"bundle with a script", signPkg(t, script, "2026.12.9", sk, nil).Manifest, script, datasync.ErrBundle},
		{"bundle with a traversal path", signPkg(t, traversal, "2026.12.10", sk, nil).Manifest, traversal, datasync.ErrBundle},
		{"manifest for a newer tool", makePkg(t, treeRev(t, 6), "2026.12.6", sk, func(m *datasync.Manifest) { m.MinToolVersion = "9.0.0" }).Manifest, good.Bundle, datasync.ErrToolTooOld},
		{"other schema", makePkg(t, treeRev(t, 6), "2026.12.6", sk, func(m *datasync.Manifest) { m.SchemaVersion = 7 }).Manifest, good.Bundle, datasync.ErrSchema},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := st.Install(c.manifest, c.bundle)
			if err == nil {
				t.Fatal("accepted")
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if !sameSnapshot(before, snapshot(t, st.Dir())) {
				t.Fatal("a rejected install changed the cache")
			}
			if st.Current() != "2026.12.5" {
				t.Fatalf("data in use became %s", st.Current())
			}
		})
	}
	// And the good one still installs afterwards.
	mustInstall(t, st, good)
}

func rawBundleFromTree(tree fstest.MapFS) []byte {
	var files []rawFile
	for name, f := range tree {
		files = append(files, rawFile{Path: name, Content: string(f.Data)})
	}
	return rawBundle(1, files...)
}

func TestInstallSameVersionIsUpToDate(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	st := newStore(t, newClock(), pub)
	p := makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil)
	mustInstall(t, st, p)
	res, err := st.Import(p.Manifest, p.Bundle)
	if err != nil || !res.UpToDate || res.Installed {
		t.Fatalf("re-import: %+v, %v", res, err)
	}
	// A manifest equal to the baseline is also "nothing to do", not an error.
	base := makePkg(t, treeRev(t, 0), "2026.12.0", sk, nil)
	st2 := newStore(t, newClock(), pub)
	res, err = st2.Import(base.Manifest, base.Bundle)
	if err != nil || !res.UpToDate {
		t.Fatalf("import of the baseline version: %+v, %v", res, err)
	}
}

// An expired manifest blocks updates only: data already installed keeps working.
func TestExpiryBlocksUpdatesNeverUse(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	clk := newClock()
	st := newStore(t, clk, pub)
	p := makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil)
	mustInstall(t, st, p)

	clk.Advance(120 * 24 * time.Hour) // far past expires_at
	l := st.Load()
	if l.Source != datasync.SourceCache || l.Version != "2026.12.1" || l.Problem != "" {
		t.Fatalf("expired data is no longer used: %+v", l)
	}
	rep := st.VerifyInstalled()
	if len(rep.Problems) != 0 || !rep.Expired {
		t.Fatalf("verify: %+v", rep)
	}
	// New data signed long ago and now expired is refused...
	if _, err := st.Install(makePkg(t, treeRev(t, 2), "2026.12.2", sk, nil).Manifest, nil); !errors.Is(err, datasync.ErrExpired) {
		t.Fatalf("expired update: %v", err)
	}
	// ...but a fresh manifest is accepted.
	fresh := makePkg(t, treeRev(t, 2), "2026.12.2", sk, func(m *datasync.Manifest) {
		m.IssuedAt, m.ExpiresAt = clk.Now().Add(-time.Hour), clk.Now().Add(30*24*time.Hour)
	})
	mustInstall(t, st, fresh)
}

func TestExpiredBaselineDataStillWorksOffline(t *testing.T) {
	t.Parallel()
	st := newStore(t, newClock()) // no keys, no cache
	if l := st.Load(); l.Source != datasync.SourceBaseline || l.FS == nil {
		t.Fatalf("%+v", l)
	}
}

func TestCacheTamperingFallsBackToBaseline(t *testing.T) {
	pub, sk := newKey(t)
	mk := func(t *testing.T) (*datasync.Store, string) {
		st := newStore(t, newClock(), pub)
		mustInstall(t, st, makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
		return st, filepath.Join(st.Dir(), "bundles", "2026.12.1")
	}
	cases := map[string]func(t *testing.T, st *datasync.Store, dir string){
		"bundle edited": func(t *testing.T, st *datasync.Store, dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, "bundle.json"))
			b[len(b)/2] ^= 0x01
			_ = os.WriteFile(filepath.Join(dir, "bundle.json"), b, 0o600)
		},
		"bundle truncated": func(t *testing.T, st *datasync.Store, dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, "bundle.json"))
			_ = os.WriteFile(filepath.Join(dir, "bundle.json"), b[:len(b)-5], 0o600)
		},
		"bundle replaced by another signed one": func(t *testing.T, st *datasync.Store, dir string) {
			other := makePkg(t, treeRev(t, 9), "2026.12.9", sk, nil)
			_ = os.WriteFile(filepath.Join(dir, "bundle.json"), other.Bundle, 0o600)
		},
		"manifest edited": func(t *testing.T, st *datasync.Store, dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
			b = bytes.Replace(b, []byte(`"payload": "`), []byte(`"payload": "A`), 1)
			_ = os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o600)
		},
		"bundle deleted": func(t *testing.T, st *datasync.Store, dir string) {
			_ = os.Remove(filepath.Join(dir, "bundle.json"))
		},
		"manifest of another version": func(t *testing.T, st *datasync.Store, dir string) {
			other := makePkg(t, treeRev(t, 9), "2026.12.9", sk, nil)
			_ = os.WriteFile(filepath.Join(dir, "manifest.json"), other.Manifest, 0o600)
		},
		"state points outside the cache": func(t *testing.T, st *datasync.Store, dir string) {
			_ = os.WriteFile(filepath.Join(st.Dir(), "state.json"), []byte(`{"schema_version":1,"active":"../../../etc"}`), 0o600)
		},
		"state is garbage": func(t *testing.T, st *datasync.Store, dir string) {
			_ = os.WriteFile(filepath.Join(st.Dir(), "state.json"), []byte("not json"), 0o600)
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, dir := mk(t)
			tamper(t, st, dir)
			l := st.Load()
			if l.Source != datasync.SourceBaseline || l.Version != "2026.12.0" {
				t.Fatalf("tampered cache was used: %+v", l)
			}
			if l.Problem == "" {
				t.Error("the damage was not reported")
			}
			if rep := st.VerifyInstalled(); len(rep.Problems) == 0 {
				t.Error("verify did not notice the damage")
			}
		})
	}
}

func TestCachedDataOlderThanANewBaselineIsIgnored(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	dir := t.TempDir()
	old := datasync.NewStore(datasync.Options{Dir: dir, Baseline: data.Knowledge(), BaselineVersion: "2026.12.0", Keys: []ed25519.PublicKey{pub}, Now: newClock().Now})
	mustInstall(t, old, makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
	upgraded := datasync.NewStore(datasync.Options{Dir: dir, Baseline: data.Knowledge(), BaselineVersion: "2027.1.0", Keys: []ed25519.PublicKey{pub}, Now: newClock().Now})
	l := upgraded.Load()
	if l.Source != datasync.SourceBaseline || l.Version != "2027.1.0" || l.Note == "" || l.Problem != "" {
		t.Fatalf("%+v", l)
	}
}

func TestInterruptedInstallLeavesTheOldDataInUse(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	st := newStore(t, newClock(), pub)
	mustInstall(t, st, makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
	// Simulate a crash during a later install: a half-written staging dir and temp file.
	_ = os.MkdirAll(filepath.Join(st.Dir(), "staging-crashed"), 0o700)
	_ = os.WriteFile(filepath.Join(st.Dir(), "staging-crashed", "bundle.json"), []byte("{half"), 0o600)
	_ = os.WriteFile(filepath.Join(st.Dir(), ".tmp-123"), []byte("half"), 0o600)
	if l := st.Load(); l.Version != "2026.12.1" || l.Source != datasync.SourceCache {
		t.Fatalf("%+v", l)
	}
	mustInstall(t, st, makePkg(t, treeRev(t, 2), "2026.12.2", sk, nil))
	for _, name := range []string{"staging-crashed", ".tmp-123"} {
		if _, err := os.Stat(filepath.Join(st.Dir(), name)); err == nil {
			t.Errorf("%s was not cleaned up", name)
		}
	}
}

func TestRollbackIsExplicitAndReversible(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	st := newStore(t, newClock(), pub)
	if _, err := st.Rollback(); err == nil {
		t.Fatal("rollback with nothing installed must fail")
	}
	mustInstall(t, st, makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
	mustInstall(t, st, makePkg(t, treeRev(t, 2), "2026.12.2", sk, nil))

	if to, err := st.Rollback(); err != nil || to != "2026.12.1" {
		t.Fatalf("rollback = %q, %v", to, err)
	}
	if st.Current() != "2026.12.1" {
		t.Fatalf("current = %s", st.Current())
	}
	if to, err := st.Rollback(); err != nil || to != "2026.12.2" { // forward again
		t.Fatalf("rollback = %q, %v", to, err)
	}
	// An update to the version we rolled back from works again (it is newer).
	if _, err := st.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Install(makePkg(t, treeRev(t, 3), "2026.12.3", sk, nil).Manifest, makePkg(t, treeRev(t, 3), "2026.12.3", sk, nil).Bundle); err != nil {
		t.Fatalf("update after rollback: %v", err)
	}

	// With only one cached version, rollback returns to the built-in data and back.
	st2 := newStore(t, newClock(), pub)
	mustInstall(t, st2, makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
	if to, err := st2.Rollback(); err != nil || to != datasync.SourceBaseline || st2.Load().Source != datasync.SourceBaseline {
		t.Fatalf("rollback to baseline = %q, %v", to, err)
	}
	if to, err := st2.Rollback(); err != nil || to != "2026.12.1" {
		t.Fatalf("roll forward = %q, %v", to, err)
	}
}

// Whole update flow through the real HTTP client against a TLS test server.
func TestUpdateOverHTTP(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	clk := newClock()
	srv := newServer(t)
	st := newStore(t, clk, pub)
	ctx := context.Background()

	p1 := makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil)
	srv.publish(p1)

	res, err := st.Update(ctx, srv.fetcher(), true) // check only
	if err != nil || res.Installed || res.UpToDate || res.Manifest.Version != "2026.12.1" {
		t.Fatalf("check: %+v, %v", res, err)
	}
	if st.Current() != "2026.12.0" {
		t.Fatal("a check installed something")
	}
	if pm := st.Pending(); pm == nil || pm.Version != "2026.12.1" {
		t.Fatalf("pending = %+v", pm)
	}

	res, err = st.Update(ctx, srv.fetcher(), false)
	if err != nil || !res.Installed || res.Previous != "2026.12.0" {
		t.Fatalf("update: %+v, %v", res, err)
	}
	if st.Pending() != nil {
		t.Error("the notice must disappear once the update is installed")
	}
	res, err = st.Update(ctx, srv.fetcher(), false)
	if err != nil || !res.UpToDate {
		t.Fatalf("second update: %+v, %v", res, err)
	}
}

func TestUpdateRejectsHostileServers(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	_, strangerSk := newKey(t)
	clk := newClock()
	ctx := context.Background()

	mk := func(t *testing.T) (*datasync.Store, *server, map[string]string) {
		st := newStore(t, clk, pub)
		srv := newServer(t)
		mustInstall(t, st, makePkg(t, treeRev(t, 5), "2026.12.5", sk, nil))
		return st, srv, snapshot(t, st.Dir())
	}
	good := makePkg(t, treeRev(t, 6), "2026.12.6", sk, nil)

	flipped := append([]byte(nil), good.Bundle...)
	flipped[10] ^= 0x04
	cases := map[string]func(srv *server){
		"tampered bundle": func(srv *server) { srv.publish(good); srv.set(good.M.Bundle.Name, flipped) },
		"tampered manifest": func(srv *server) {
			srv.publish(good)
			srv.set("manifest.json", bytes.Replace(good.Manifest, []byte(`"payload": "`), []byte(`"payload": "A`), 1))
		},
		"older version served": func(srv *server) {
			srv.publish(makePkg(t, treeRev(t, 4), "2026.12.4", sk, nil))
		},
		"expired manifest": func(srv *server) {
			srv.publish(makePkg(t, treeRev(t, 6), "2026.12.6", sk, func(m *datasync.Manifest) {
				m.IssuedAt, m.ExpiresAt = testNow.Add(-90*24*time.Hour), testNow.Add(-24*time.Hour)
			}))
		},
		"wrong key": func(srv *server) { srv.publish(makePkg(t, treeRev(t, 6), "2026.12.6", strangerSk, nil)) },
		"bundle longer than signed": func(srv *server) {
			srv.publish(good)
			srv.set(good.M.Bundle.Name, append(append([]byte(nil), good.Bundle...), bytes.Repeat([]byte(" "), 4096)...))
		},
		"bundle redirected to http": func(srv *server) {
			srv.publish(good)
			plain := newPlain(t, good.Bundle)
			srv.setHandler(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, good.M.Bundle.Name) {
					http.Redirect(w, r, plain+"/"+good.M.Bundle.Name, http.StatusFound)
					return
				}
				_, _ = w.Write(good.Manifest)
			})
		},
		"oversize manifest": func(srv *server) { srv.set("manifest.json", bytes.Repeat([]byte("m"), datasync.MaxManifestBytes+10)) },
		"manifest redirected to http": func(srv *server) {
			plain := newPlain(t, good.Manifest)
			srv.setHandler(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, plain+"/manifest.json", http.StatusFound)
			})
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, srv, before := mk(t)
			setup(srv)
			if _, err := st.Update(ctx, srv.fetcher(), false); err == nil {
				t.Fatal("accepted")
			}
			if !sameSnapshot(before, snapshot(t, st.Dir())) || st.Current() != "2026.12.5" {
				t.Fatal("a rejected update changed the cache")
			}
		})
	}
}

func newPlain(t *testing.T, body []byte) string {
	t.Helper()
	s := newPlainServer(body)
	t.Cleanup(s.Close)
	return s.URL
}
