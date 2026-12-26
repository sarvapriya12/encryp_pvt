package selfupdate_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"encrypinv/internal/datasync"
	"encrypinv/internal/selfupdate"
)

func makeZip(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for n, c := range files {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, c)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func makeTarGz(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for n, c := range files {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(c))})
		io.WriteString(tw, c)
	}
	tw.Close()
	gz.Close()
	return b.Bytes()
}

var testNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := datasync.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// appHost is a download host for one release, on loopback.
type appHost struct {
	srv     *httptest.Server
	mu      sync.Mutex
	files   map[string][]byte
	hits    []string
	headers []http.Header
}

func newAppHost(t testing.TB) *appHost {
	t.Helper()
	h := &appHost{files: map[string][]byte{}}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.hits = append(h.hits, r.URL.Path)
		h.headers = append(h.headers, r.Header.Clone())
		b, ok := h.files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *appHost) set(name string, b []byte) { h.mu.Lock(); h.files[name] = b; h.mu.Unlock() }

// publish signs a release of version v for this platform with the archive given.
func (h *appHost) publish(t testing.TB, priv ed25519.PrivateKey, v string, archive []byte, edit func(*selfupdate.Release)) {
	t.Helper()
	sum := sha256.Sum256(archive)
	name := selfupdate.AssetName(runtime.GOOS, runtime.GOARCH)
	rel := selfupdate.Release{
		Version: v, IssuedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(90 * 24 * time.Hour),
		Required: true, Summary: "test release",
		Assets: []selfupdate.Asset{{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(archive))}},
	}
	if edit != nil {
		edit(&rel)
	}
	raw, err := selfupdate.Sign(rel, datasync.Signer{Label: "primary", Key: priv})
	if err != nil {
		t.Fatal(err)
	}
	h.set("release.json", raw)
	h.set(name, archive)
}

// testArchive holds a new app and a new scanner in the right format.
func testArchive(t testing.TB, app, cli string) []byte {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
		return makeZip(t, map[string]string{"encrypp" + ext: app, "encrypp-inv" + ext: cli})
	}
	return makeTarGz(t, map[string]string{"encrypp": app, "encrypp-inv": cli})
}

// installed makes a folder like an install: the app and the scanner.
func installed(t testing.TB) (dir, app, cli string) {
	t.Helper()
	dir = t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	app, cli = filepath.Join(dir, "encrypp"+ext), filepath.Join(dir, "encrypp-inv"+ext)
	os.WriteFile(app, []byte("OLD-APP"), 0o755)
	os.WriteFile(cli, []byte("OLD-CLI"), 0o755)
	return
}

func (h *appHost) updater(t testing.TB, pub ed25519.PublicKey, current, exe string) *selfupdate.Updater {
	t.Helper()
	f, err := datasync.NewFetcher(h.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &selfupdate.Updater{Fetcher: f, Keys: []ed25519.PublicKey{pub}, Now: func() time.Time { return testNow }, Current: current, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Exe: exe}
}

func read(t testing.TB, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAppUpdateReplacesTheInstalledProgramsAndCleansUp(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	h := newAppHost(t)
	h.publish(t, priv, "0.4.0", testArchive(t, "NEW-APP", "NEW-CLI"), nil)
	_, app, cli := installed(t)
	u := h.updater(t, pub, "0.3.0", app)

	rel, err := u.Check(context.Background())
	if err != nil || rel == nil || rel.Version != "0.4.0" || !rel.Required {
		t.Fatalf("Check = %+v, %v", rel, err)
	}
	var lastDone, total int64
	if err := u.Apply(context.Background(), rel, func(d, n int64) { lastDone, total = d, n }); err != nil {
		t.Fatal(err)
	}
	if lastDone != total || total == 0 {
		t.Errorf("progress ended at %d of %d", lastDone, total)
	}
	if read(t, app) != "NEW-APP" || read(t, cli) != "NEW-CLI" {
		t.Fatalf("programs are %q and %q", read(t, app), read(t, cli))
	}
	if read(t, app+".old") != "OLD-APP" {
		t.Errorf("the previous app was not kept aside until the next start")
	}
	u.CleanLeftovers()
	for _, p := range []string{app + ".old", cli + ".old", app + ".new", cli + ".new"} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s is still there after CleanLeftovers", p)
		}
	}
	// the requests carry only the generic client name
	for _, hd := range h.headers {
		if hd.Get("User-Agent") != "encrypp-inv" || hd.Get("Referer") != "" || hd.Get("Cookie") != "" {
			t.Errorf("request headers %v", hd)
		}
	}
}

func TestAppCheckSaysNothingWhenCurrentOrNewer(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	h := newAppHost(t)
	h.publish(t, priv, "0.3.0", testArchive(t, "A", "B"), nil)
	for _, cur := range []string{"0.3.0", "v0.3.0", "0.3.1", "1.0.0"} {
		rel, err := h.updater(t, pub, cur, "x").Check(context.Background())
		if rel != nil || err != nil {
			t.Errorf("running %s: Check = %+v, %v (want nothing to do)", cur, rel, err)
		}
	}
}

func TestAppReleaseIsRefusedWhenNotSignedByATrustedKeyOrAltered(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	_, otherPriv := newKey(t)
	archive := testArchive(t, "NEW", "NEW")
	check := func(name string, wantErr error, setup func(h *appHost)) {
		t.Helper()
		h := newAppHost(t)
		setup(h)
		rel, err := h.updater(t, pub, "0.3.0", "x").Check(context.Background())
		if rel != nil || !errors.Is(err, wantErr) {
			t.Errorf("%s: got %+v, %v; want %v", name, rel, err, wantErr)
		}
	}
	check("signed by a stranger", datasync.ErrSignature, func(h *appHost) { h.publish(t, otherPriv, "0.4.0", archive, nil) })
	check("payload altered", datasync.ErrSignature, func(h *appHost) {
		h.publish(t, priv, "0.4.0", archive, nil)
		h.files["release.json"] = bytes.Replace(h.files["release.json"], []byte(`"payload": "e`), []byte(`"payload": "f`), 1)
	})
	check("expired", datasync.ErrExpired, func(h *appHost) {
		h.publish(t, priv, "0.4.0", archive, func(r *selfupdate.Release) {
			r.IssuedAt, r.ExpiresAt = testNow.Add(-48*time.Hour), testNow.Add(-time.Hour)
		})
	})
	check("issued in the future", datasync.ErrNotYetValid, func(h *appHost) {
		h.publish(t, priv, "0.4.0", archive, func(r *selfupdate.Release) {
			r.IssuedAt, r.ExpiresAt = testNow.Add(72*time.Hour), testNow.Add(90*24*time.Hour)
		})
	})
	check("no host answer", datasync.ErrFetch, func(h *appHost) {})
	// a data manifest signature is not an app release signature
	check("data manifest signature reused", datasync.ErrSignature, func(h *appHost) {
		payload := []byte(`{"format":1,"version":"0.4.0","issued_at":"2026-12-09T10:00:00Z","expires_at":"2027-03-09T10:00:00Z","required":true,"summary":"x","assets":[]}`)
		raw, err := datasync.SignPayload(payload, datasync.Signer{Label: "primary", Key: priv})
		if err != nil {
			t.Fatal(err)
		}
		h.set("release.json", raw)
	})
}

func TestAppDownloadMustMatchTheSignedHashAndSize(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	archive := testArchive(t, "NEW-APP", "NEW-CLI")
	for name, mutate := range map[string]func(b []byte) []byte{
		"same size, one byte changed": func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)/2] ^= 0xff; return c },
		"shorter":                     func(b []byte) []byte { return b[:len(b)-5] },
		"longer":                      func(b []byte) []byte { return append(append([]byte(nil), b...), "extra"...) },
	} {
		h := newAppHost(t)
		h.publish(t, priv, "0.4.0", archive, nil)
		h.set(selfupdate.AssetName(runtime.GOOS, runtime.GOARCH), mutate(archive))
		_, app, cli := installed(t)
		u := h.updater(t, pub, "0.3.0", app)
		rel, err := u.Check(context.Background())
		if err != nil || rel == nil {
			t.Fatalf("%s: Check = %+v, %v", name, rel, err)
		}
		err = u.Apply(context.Background(), rel, nil)
		if err == nil {
			t.Errorf("%s: Apply accepted the archive", name)
		}
		if read(t, app) != "OLD-APP" || read(t, cli) != "OLD-CLI" {
			t.Errorf("%s: the installed programs changed", name)
		}
	}
}

func TestAppArchiveOnlyYieldsTheTwoProgramsAndNothingElse(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"zip", "tar.gz"} {
		name := "encrypp_x." + kind
		mk := map[string]func(testing.TB, map[string]string) []byte{"zip": makeZip, "tar.gz": makeTarGz}[kind]
		files, err := selfupdate.ExtractApp(mk(t, map[string]string{
			"encrypp": "APP", "encrypp-inv": "CLI", "../evil": "X", "sub/encrypp": "NESTED", "README": "r", "encrypp.exe.bak": "b",
		}), name, selfupdate.DefaultPrograms)
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 2 || string(files["encrypp"]) != "APP" || string(files["encrypp-inv"]) != "CLI" {
			t.Errorf("%s: got %d entries %v", kind, len(files), files)
		}
		if _, err := selfupdate.ExtractApp(mk(t, map[string]string{"encrypp-inv": "CLI"}), name, selfupdate.DefaultPrograms); err == nil {
			t.Errorf("%s: an archive without the app was accepted", kind)
		}
	}
	if _, err := selfupdate.ExtractApp([]byte("not an archive"), "encrypp_x.zip", selfupdate.DefaultPrograms); err == nil {
		t.Error("garbage accepted as a zip")
	}
}

func TestReplaceExecutablesPutsEverythingBackWhenOneStepFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	os.WriteFile(a, []byte("OLD-A"), 0o755)
	err := selfupdate.ReplaceExecutables([]selfupdate.Swap{
		{Path: a, Data: []byte("NEW-A")},
		{Path: filepath.Join(dir, "missing", "b"), Data: []byte("NEW-B")},
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if read(t, a) != "OLD-A" {
		t.Errorf("a = %q after a failed update", read(t, a))
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.new")); len(left) != 0 {
		t.Errorf("staged files left behind: %v", left)
	}
}

// TestHoldProcess is the running program of the next test: when started by it,
// it waits until its stdin closes.
func TestHoldProcess(t *testing.T) {
	if os.Getenv("ENCRYPP_TEST_HOLD") == "" {
		t.Skip("helper for TestAProgramThatIsRunningCanBeReplaced")
	}
	io.Copy(io.Discard, os.Stdin)
}

func TestAProgramThatIsRunningCanBeReplaced(t *testing.T) {
	dir := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	app := filepath.Join(dir, "encrypp"+ext)
	src, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(app, src, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(app, "-test.run=^TestHoldProcess$")
	cmd.Env = append(os.Environ(), "ENCRYPP_TEST_HOLD=1")
	stdin, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	time.Sleep(300 * time.Millisecond) // it is running now
	if err := selfupdate.ReplaceExecutables([]selfupdate.Swap{{Path: app, Data: []byte("NEW-APP")}}); err != nil {
		t.Fatalf("replacing a running program: %v", err)
	}
	if read(t, app) != "NEW-APP" {
		t.Errorf("app = %q", read(t, app))
	}
	selfupdate.CleanOld(app) // may fail while it runs on Windows; must not panic
	stdin.Close()
	cmd.Wait()
	selfupdate.CleanOld(app)
	if _, err := os.Stat(app + ".old"); err == nil {
		t.Errorf("the old program is still there after it exited and CleanOld ran")
	}
}

func TestUpdatesAreOffForDevelopmentBuildsAndWhenSwitchedOff(t *testing.T) {
	t.Parallel()
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	for name, c := range map[string]struct {
		cur string
		kv  map[string]string
	}{
		"development build": {"", nil},
		"dev":               {"dev", nil},
		"switched off":      {"0.3.0", map[string]string{"ENCRYP_NO_UPDATE_CHECK": "1"}},
	} {
		u, err := selfupdate.New(env(c.kv), c.cur)
		if u != nil || err != nil {
			t.Errorf("%s: got %v, %v", name, u, err)
		}
	}
	u, err := selfupdate.New(env(map[string]string{"ENCRYP_APP_URL": "http://127.0.0.1:1"}), "0.3.0")
	if err != nil || u == nil {
		t.Fatalf("a release build must check: %v, %v", u, err)
	}
	if _, err := selfupdate.New(env(map[string]string{"ENCRYP_APP_URL": "http://example.com"}), "0.3.0"); err == nil {
		t.Error("plain http to a non-loopback host was accepted")
	}
}

// ---- how the release format may grow ----

// ctx is the signing context clients in the field verify with. It is written out
// here on purpose: changing it in the code would strand every installed app.
const ctx040 = "encrypp app release v1\n"

func signRaw(t testing.TB, priv ed25519.PrivateKey, payload string) []byte {
	t.Helper()
	raw, err := datasync.SignDocument(ctx040, []byte(payload), datasync.Signer{Label: "primary", Key: priv})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAReleaseThatWasPublishedStillReads(t *testing.T) {
	t.Parallel()
	// release-0.4.0.json is the file that went live with 0.4.0, signed with the
	// project's real key. Every later version of the app must keep reading it.
	raw, err := os.ReadFile("testdata/release-0.4.0.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := datasync.LoadConfig(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	keys, err := cfg.Keys()
	if err != nil || len(keys) == 0 {
		t.Fatalf("keys: %v %v", keys, err)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	rel, err := selfupdate.Verify(raw, keys, now, "0.3.9")
	if err != nil || rel.Version != "0.4.0" || !rel.Required || len(rel.Assets) != 6 {
		t.Fatalf("Verify = %+v, %v", rel, err)
	}
	for _, a := range rel.Assets {
		if a.Name != selfupdate.AssetName(a.OS, a.Arch) {
			t.Errorf("archive naming changed: %s", a.Name)
		}
	}
}

func TestTheReaderIgnoresFieldsAndPlatformsItDoesNotKnow(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	sum := strings.Repeat("a", 64)
	payload := `{"format":1,"version":"0.9.0","issued_at":"2026-12-09T10:00:00Z","expires_at":"2027-03-09T10:00:00Z",
	  "required":false,"summary":"later","channel":"beta","notes_url":"https://example.org/n","rollout":{"percent":10},
	  "assets":[{"os":"plan9","arch":"mips","name":"whatever/../x","sha256":"zz","size":0,"signature":"x"},
	            {"os":"linux","arch":"riscv64","name":"encrypp_linux_riscv64.tar.gz","sha256":"` + sum + `","size":5},
	            {"os":"windows","arch":"amd64","name":"encrypp_windows_amd64.zip","sha256":"` + sum + `","size":5,"delta_from":"0.8.0"}]}`
	rel, err := selfupdate.Verify(signRaw(t, priv, payload), []ed25519.PublicKey{pub}, testNow, "0.8.0")
	if err != nil || rel.Version != "0.9.0" {
		t.Fatalf("Verify = %+v, %v", rel, err)
	}
	if _, err := rel.AssetFor("windows", "amd64"); err != nil {
		t.Errorf("known platform lost: %v", err)
	}
	if _, err := rel.AssetFor("plan9", "mips"); err != nil {
		t.Logf("unknown platforms stay listed but are never chosen: %v", err)
	}
}

func TestAFormatNobodyCanReadIsRefusedWithAClearReason(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	payload := `{"format":2,"version":"0.9.0","issued_at":"2026-12-09T10:00:00Z","expires_at":"2027-03-09T10:00:00Z","required":true,"summary":"x","assets":[]}`
	_, err := selfupdate.Verify(signRaw(t, priv, payload), []ed25519.PublicKey{pub}, testNow, "0.8.0")
	if !errors.Is(err, datasync.ErrMalformed) || !strings.Contains(err.Error(), "installer") {
		t.Errorf("err = %v", err)
	}
}

func TestRulesForWhatARowOfTheReleaseMayName(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	sum := strings.Repeat("b", 64)
	asset := func(name, s string, size int) string {
		return `{"os":"windows","arch":"amd64","name":"` + name + `","sha256":"` + s + `","size":` + strconv.Itoa(size) + `}`
	}
	base := func(assets, extra string) string {
		return `{"format":1,"version":"0.9.0","issued_at":"2026-12-09T10:00:00Z","expires_at":"2027-03-09T10:00:00Z","required":true,"summary":"x","assets":[` + assets + `]` + extra + `}`
	}
	for name, payload := range map[string]string{
		"a folder in the archive name":         base(asset("a/b.zip", sum, 5), ""),
		"an archive that is not zip or tar.gz": base(asset("encrypp.exe", sum, 5), ""),
		"a short hash":                         base(asset("encrypp_windows_amd64.zip", "abc", 5), ""),
		"a size of zero":                       base(asset("encrypp_windows_amd64.zip", sum, 0), ""),
		"programs without the app":             base(asset("encrypp_windows_amd64.zip", sum, 5), `,"programs":["encrypp-inv"]`),
		"a program with a path":                base(asset("encrypp_windows_amd64.zip", sum, 5), `,"programs":["encrypp","../evil"]`),
		"a program of another product":         base(asset("encrypp_windows_amd64.zip", sum, 5), `,"programs":["encrypp","curl"]`),
		"a program twice":                      base(asset("encrypp_windows_amd64.zip", sum, 5), `,"programs":["encrypp","encrypp"]`),
	} {
		if _, err := selfupdate.Verify(signRaw(t, priv, payload), []ed25519.PublicKey{pub}, testNow, "0.8.0"); !errors.Is(err, datasync.ErrMalformed) {
			t.Errorf("%s: err = %v, want a malformed release", name, err)
		}
	}
}

func TestAReleaseCanAddAProgramWithoutAChangeToTheApp(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	h := newAppHost(t)
	ext := ""
	var archive []byte
	files := map[string]string{"encrypp": "NEW-APP", "encrypp-inv": "NEW-CLI", "encrypp-extra": "NEW-EXTRA", "notes.txt": "ignored"}
	if runtime.GOOS == "windows" {
		ext = ".exe"
		files = map[string]string{"encrypp.exe": "NEW-APP", "encrypp-inv.exe": "NEW-CLI", "encrypp-extra.exe": "NEW-EXTRA", "notes.txt": "ignored"}
		archive = makeZip(t, files)
	} else {
		archive = makeTarGz(t, files)
	}
	h.publish(t, priv, "0.9.0", archive, func(r *selfupdate.Release) { r.Programs = []string{"encrypp", "encrypp-inv", "encrypp-extra"} })
	dir, app, cli := installed(t)
	u := h.updater(t, pub, "0.8.0", app)
	rel, err := u.Check(context.Background())
	if err != nil || rel == nil {
		t.Fatalf("Check = %+v, %v", rel, err)
	}
	if err := u.Apply(context.Background(), rel, nil); err != nil {
		t.Fatal(err)
	}
	if read(t, app) != "NEW-APP" || read(t, cli) != "NEW-CLI" || read(t, filepath.Join(dir, "encrypp-extra"+ext)) != "NEW-EXTRA" {
		t.Error("the listed programs were not all installed")
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err == nil {
		t.Error("an unlisted file was written")
	}
	u.CleanLeftovers()
	if left, _ := filepath.Glob(filepath.Join(dir, "*.old")); len(left) != 0 {
		t.Errorf("left over: %v", left)
	}
}

func TestTheShortNameIsUpdatedWithTheApp(t *testing.T) {
	t.Parallel()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	for _, runAs := range []string{"encrypp", "encrp"} {
		pub, priv := newKey(t)
		h := newAppHost(t)
		h.publish(t, priv, "0.5.0", testArchive(t, "NEW-APP", "NEW-CLI"), nil)
		dir, app, cli := installed(t)
		short := filepath.Join(dir, "encrp"+ext)
		os.WriteFile(short, []byte("OLD-APP"), 0o755)
		u := h.updater(t, pub, "0.4.0", filepath.Join(dir, runAs+ext))
		rel, err := u.Check(context.Background())
		if err != nil || rel == nil {
			t.Fatalf("%s: Check = %+v, %v", runAs, rel, err)
		}
		if err := u.Apply(context.Background(), rel, nil); err != nil {
			t.Fatalf("%s: %v", runAs, err)
		}
		for _, p := range []string{app, short} {
			if read(t, p) != "NEW-APP" {
				t.Errorf("started as %s: %s is %q", runAs, filepath.Base(p), read(t, p))
			}
		}
		if read(t, cli) != "NEW-CLI" {
			t.Errorf("started as %s: the scanner is %q", runAs, read(t, cli))
		}
	}
}

func TestTheShortNameIsCreatedWhenAnOlderInstallLacksIt(t *testing.T) {
	t.Parallel()
	pub, priv := newKey(t)
	h := newAppHost(t)
	h.publish(t, priv, "0.5.0", testArchive(t, "NEW-APP", "NEW-CLI"), nil)
	dir, app, _ := installed(t)
	u := h.updater(t, pub, "0.4.0", app)
	rel, _ := u.Check(context.Background())
	if err := u.Apply(context.Background(), rel, nil); err != nil {
		t.Fatal(err)
	}
	ext := filepath.Ext(app)
	if read(t, filepath.Join(dir, "encrp"+ext)) != "NEW-APP" {
		t.Errorf("the short name was not created")
	}
}

func TestEnsureAliasesFillsAMissingShortNameOnly(t *testing.T) {
	t.Parallel()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	// missing: created as a copy of the app
	dir, app, _ := installed(t)
	selfupdate.EnsureAliases(app, "0.5.0")
	short := filepath.Join(dir, "encrp"+ext)
	if read(t, short) != "OLD-APP" {
		t.Errorf("the short name was not made: %q", read(t, short))
	}
	// present: left alone
	os.WriteFile(short, []byte("USERS-OWN"), 0o755)
	selfupdate.EnsureAliases(app, "0.5.0")
	if read(t, short) != "USERS-OWN" {
		t.Errorf("an existing short name was replaced")
	}
	// a development build, or a program that is not the app: nothing is made
	dir2, app2, _ := installed(t)
	selfupdate.EnsureAliases(app2, "")
	selfupdate.EnsureAliases(filepath.Join(dir2, "encrypp-inv"+ext), "0.5.0")
	if _, err := os.Stat(filepath.Join(dir2, "encrp"+ext)); err == nil {
		t.Errorf("a short name was made for a development build or another program")
	}
}
