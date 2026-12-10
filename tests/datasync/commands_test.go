package datasync_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/commands"
	"encrypinv/internal/datasync"
)

// plainHost is a loopback http data host (the commands build their own HTTP
// client, so the tests use the loopback exception rather than a TLS server).
type plainHost struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string][]byte
	reqs  int
}

func newPlainHost(t *testing.T) *plainHost {
	t.Helper()
	h := &plainHost{files: map[string][]byte{}}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.reqs++
		b, ok := h.files[strings.TrimPrefix(r.URL.Path, "/")]
		h.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(h.Close)
	return h
}

func (h *plainHost) publish(p pkg) {
	h.mu.Lock()
	h.files["manifest.json"] = p.Manifest
	h.files[p.M.Bundle.Name] = p.Bundle
	h.mu.Unlock()
}
func (h *plainHost) set(name string, b []byte) {
	h.mu.Lock()
	h.files[name] = b
	h.mu.Unlock()
}
func (h *plainHost) requests() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reqs
}

type cli struct {
	t   *testing.T
	env map[string]string
	tty bool
}

func newCLI(t *testing.T, extra ...string) *cli {
	t.Helper()
	c := &cli{t: t, env: map[string]string{
		"ENCRYP_CACHE_DIR":  t.TempDir(),
		"ENCRYP_CONFIG_DIR": t.TempDir(),
	}}
	for i := 0; i+1 < len(extra); i += 2 {
		c.env[extra[i]] = extra[i+1]
	}
	return c
}

func (c *cli) trust(pub []byte) {
	c.env[datasync.EnvExtraKeys] = hexOfBytes(pub)
}

func hexOfBytes(b []byte) string {
	const digits = "0123456789abcdef"
	var s strings.Builder
	for _, x := range b {
		s.WriteByte(digits[x>>4])
		s.WriteByte(digits[x&15])
	}
	return s.String()
}

func (c *cli) environ() *commands.Env {
	var out, errb bytes.Buffer
	return &commands.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, IsTTY: c.tty, Version: "1.0.0",
		Getenv: func(k string) string { return c.env[k] },
	}
}

// do runs args the way the orchestrator wires it: global flags first, then Run.
func (c *cli) do(args ...string) (code int, stdout, stderr string) {
	c.t.Helper()
	env := c.environ()
	env2, rest := commands.ApplyGlobalFlags(env, args)
	code = commands.Run(context.Background(), rest, env2)
	return code, env.Stdout.(*bytes.Buffer).String(), env.Stderr.(*bytes.Buffer).String()
}

func TestGlobalOfflineFlagIsStrippedAnywhere(t *testing.T) {
	t.Parallel()
	env := &commands.Env{Getenv: func(string) string { return "" }}
	cases := []struct {
		in      []string
		rest    []string
		offline bool
	}{
		{[]string{"--offline", "data", "status"}, []string{"data", "status"}, true},
		{[]string{"data", "status", "--offline"}, []string{"data", "status"}, true},
		{[]string{"data", "--offline", "status"}, []string{"data", "status"}, true},
		{[]string{"data", "status"}, []string{"data", "status"}, false},
		{[]string{"knowledge", "resolve", "--", "--offline"}, []string{"knowledge", "resolve", "--", "--offline"}, false},
		{[]string{"data", "--offline=false", "status"}, []string{"data", "status"}, false},
	}
	for _, c := range cases {
		e2, rest := commands.ApplyGlobalFlags(env, c.in)
		if strings.Join(rest, " ") != strings.Join(c.rest, " ") {
			t.Errorf("%v -> %v, want %v", c.in, rest, c.rest)
		}
		if got := e2.Getenv(datasync.EnvOffline) != ""; got != c.offline {
			t.Errorf("%v: offline = %v, want %v", c.in, got, c.offline)
		}
	}
	if env.Getenv(datasync.EnvOffline) != "" {
		t.Error("the caller's Env was modified")
	}
}

func TestDataStatusOnTheBaseline(t *testing.T) {
	t.Parallel()
	c := newCLI(t)
	code, out, errs := c.do("data", "status")
	if code != 0 || !strings.Contains(out, "baseline 2026.12.0") || !strings.Contains(out, "none embedded yet") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	code, out, _ = c.do("data", "status", "--json")
	var js map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &js) != nil || js["source"] != "baseline" || js["version"] != "2026.12.0" {
		t.Fatalf("json status: exit %d %s", code, out)
	}
	if code, out, errs := c.do("data", "verify"); code != 0 || !strings.Contains(out, "ok: baseline") {
		t.Fatalf("verify: exit %d\n%s\n%s", code, out, errs)
	}
}

func TestDataUsageErrors(t *testing.T) {
	t.Parallel()
	c := newCLI(t)
	for _, args := range [][]string{
		{"data"}, {"data", "frobnicate"}, {"data", "status", "extra"}, {"data", "import"}, {"data", "import", "a", "b"},
		{"data", "update", "x"}, {"data", "notice", "maybe"}, {"data", "verify", "a", "b"},
	} {
		if code, _, _ := c.do(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	// With keys embedded the --url check is the one that fails, not the missing keys.
	pub, _ := newKey(t)
	c.trust(pub)
	if code, _, errs := c.do("data", "update", "--url", "http://example.invalid"); code != 2 || !strings.Contains(errs, "https") {
		t.Errorf("plain http url: exit %d %s", code, errs)
	}
}

func TestOfflineNeverTouchesTheNetwork(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	host := newPlainHost(t)
	host.publish(makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
	c := newCLI(t, datasync.EnvDataURL, host.URL)
	c.trust(pub)
	for _, args := range [][]string{
		{"--offline", "data", "update"}, {"data", "update", "--offline"}, {"data", "update", "--check", "--offline"},
	} {
		if code, _, errs := c.do(args...); code != 2 || !strings.Contains(errs, "offline") {
			t.Errorf("%v: exit %d %s", args, code, errs)
		}
	}
	c.env[datasync.EnvOffline] = "1"
	if code, _, _ := c.do("data", "update"); code != 2 {
		t.Errorf("ENCRYP_OFFLINE: exit %d", code)
	}
	// Everything else still works offline, from the baseline.
	if code, out, _ := c.do("--offline", "data", "status"); code != 0 || !strings.Contains(out, "offline mode") {
		t.Errorf("status offline: %d %s", code, out)
	}
	if code, _, _ := c.do("--offline", "knowledge", "resolve", "sha256"); code != 0 {
		t.Errorf("knowledge offline: %d", code)
	}
	if n := host.requests(); n != 0 {
		t.Fatalf("%d request(s) made in offline mode", n)
	}
}

func TestUpdateWithoutEmbeddedKeysIsRefusedWithoutANetworkRequest(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	_ = pub
	host := newPlainHost(t)
	host.publish(makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
	c := newCLI(t, datasync.EnvDataURL, host.URL) // placeholder config: no keys
	code, _, errs := c.do("data", "update")
	if code != 3 || !strings.Contains(errs, "signing keys") {
		t.Fatalf("exit %d %s", code, errs)
	}
	if host.requests() != 0 {
		t.Fatal("a request was made although no key could verify the answer")
	}
}

func TestDataLifecycleThroughTheCommand(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	host := newPlainHost(t)
	c := newCLI(t, datasync.EnvDataURL, host.URL)
	c.trust(pub)

	p1 := makePkg(t, treeRev(t, 1), "2026.12.1", sk, func(m *datasync.Manifest) { m.Summary = "first" })
	host.publish(p1)
	if code, out, errs := c.do("data", "update", "--check"); code != 0 || !strings.Contains(out, "update available: 2026.12.1") {
		t.Fatalf("check: %d\n%s\n%s", code, out, errs)
	}
	if _, out, _ := c.do("data", "status"); !strings.Contains(out, "baseline 2026.12.0") || !strings.Contains(out, "update available: 2026.12.1") {
		t.Fatalf("status after check:\n%s", out)
	}
	if code, out, errs := c.do("data", "update"); code != 0 || !strings.Contains(out, "installed 2026.12.1") {
		t.Fatalf("update: %d\n%s\n%s", code, out, errs)
	}
	if _, out, _ := c.do("data", "status"); !strings.Contains(out, "cache 2026.12.1") || strings.Contains(out, "update available") {
		t.Fatalf("status after update:\n%s", out)
	}
	if code, out, _ := c.do("data", "update"); code != 0 || !strings.Contains(out, "up to date") {
		t.Fatalf("second update: %d %s", code, out)
	}
	if code, out, errs := c.do("data", "verify"); code != 0 || !strings.Contains(out, "cache 2026.12.1") {
		t.Fatalf("verify: %d %s %s", code, out, errs)
	}

	host.publish(makePkg(t, treeRev(t, 2), "2026.12.2", sk, nil))
	if code, _, _ := c.do("data", "update"); code != 0 {
		t.Fatal("second install failed")
	}
	if code, out, _ := c.do("data", "rollback"); code != 0 || !strings.Contains(out, "now using: 2026.12.1") {
		t.Fatalf("rollback: %d %s", code, out)
	}
	if _, out, _ := c.do("data", "status", "--json"); !strings.Contains(out, `"version": "2026.12.1"`) || !strings.Contains(out, `"previous": "2026.12.2"`) {
		t.Fatalf("status json after rollback:\n%s", out)
	}

	// A tampered bundle on the server is refused and the data in use is unchanged.
	p3 := makePkg(t, treeRev(t, 3), "2026.12.3", sk, nil)
	host.publish(p3)
	bad := append([]byte(nil), p3.Bundle...)
	bad[5] ^= 0x10
	host.set(p3.M.Bundle.Name, bad)
	code, _, errs := c.do("data", "update")
	if code != 3 || !strings.Contains(errs, "nothing was changed") {
		t.Fatalf("tampered update: %d %s", code, errs)
	}
	if _, out, _ := c.do("data", "status"); !strings.Contains(out, "cache 2026.12.1") {
		t.Fatalf("data in use changed after a rejected update:\n%s", out)
	}
}

func writePkg(t *testing.T, dir string, p pkg) (bundle, manifest string) {
	t.Helper()
	bundle = filepath.Join(dir, p.M.Bundle.Name)
	manifest = filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(bundle, p.Bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, p.Manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	return
}

func TestImportAndVerifyFiles(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	c := newCLI(t)
	c.trust(pub)
	dir := t.TempDir()
	p := makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil)
	bundle, manifest := writePkg(t, dir, p)

	if code, out, errs := c.do("--offline", "data", "verify", bundle); code != 0 || !strings.Contains(out, "nothing installed") {
		t.Fatalf("verify files: %d\n%s\n%s", code, out, errs)
	}
	if _, out, _ := c.do("data", "status"); !strings.Contains(out, "baseline 2026.12.0") {
		t.Fatalf("verify installed something:\n%s", out)
	}
	if code, out, errs := c.do("--offline", "data", "import", bundle); code != 0 || !strings.Contains(out, "installed 2026.12.1") {
		t.Fatalf("import: %d\n%s\n%s", code, out, errs)
	}
	if code, out, _ := c.do("--offline", "data", "import", bundle, "--manifest", manifest); code != 0 || !strings.Contains(out, "already using") {
		t.Fatalf("re-import: %d %s", code, out)
	}

	// A tampered file is refused by verify (exit 1) and import (exit 3).
	tampered := append([]byte(nil), p.Bundle...)
	tampered[7] ^= 1
	badDir := t.TempDir()
	badBundle := filepath.Join(badDir, p.M.Bundle.Name)
	_ = os.WriteFile(badBundle, tampered, 0o644)
	_ = os.WriteFile(filepath.Join(badDir, "manifest.json"), p.Manifest, 0o644)
	if code, _, errs := c.do("data", "verify", badBundle); code != 1 || !strings.Contains(errs, "verify failed") {
		t.Fatalf("verify tampered: %d %s", code, errs)
	}
	p2 := makePkg(t, treeRev(t, 2), "2026.12.2", sk, nil)
	tampered2 := append([]byte(nil), p2.Bundle...)
	tampered2[7] ^= 1
	_ = os.WriteFile(badBundle, tampered2, 0o644)
	_ = os.WriteFile(filepath.Join(badDir, "manifest.json"), p2.Manifest, 0o644)
	if code, _, errs := c.do("data", "import", badBundle); code != 3 || !strings.Contains(errs, "nothing was changed") {
		t.Fatalf("import tampered: %d %s", code, errs)
	}
	if code, _, _ := c.do("data", "import", filepath.Join(dir, "missing.json")); code != 3 {
		t.Fatalf("import of a missing file: %d", code)
	}
}

func TestImportWithoutKeysIsRefused(t *testing.T) {
	t.Parallel()
	_, sk := newKey(t)
	c := newCLI(t) // placeholder build: no keys
	bundle, _ := writePkg(t, t.TempDir(), makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
	if code, _, _ := c.do("data", "import", bundle); code != 3 {
		t.Fatalf("exit %d", code)
	}
}

func TestNoticeSettingCommand(t *testing.T) {
	t.Parallel()
	c := newCLI(t)
	if _, out, _ := c.do("data", "notice"); !strings.Contains(out, "on") {
		t.Fatalf("default: %s", out)
	}
	if code, out, _ := c.do("data", "notice", "off"); code != 0 || !strings.Contains(out, "off") {
		t.Fatalf("off: %d %s", code, out)
	}
	if _, out, _ := c.do("data", "status"); !strings.Contains(out, "disabled: turned off") {
		t.Fatalf("status:\n%s", out)
	}
	if _, out, _ := c.do("data", "notice", "on"); !strings.Contains(out, "on") {
		t.Fatalf("on: %s", out)
	}
}

// The hook the orchestrator wires into Run: notice once a day, on a terminal,
// never in CI, never for the data command, from stderr only.
func TestStartUpdateNoticeHook(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	host := newPlainHost(t)
	host.publish(makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))

	mk := func(t *testing.T, tty bool, extra ...string) (*cli, *commands.Env, *bytes.Buffer, *bytes.Buffer) {
		c := newCLI(t, append([]string{datasync.EnvDataURL, host.URL}, extra...)...)
		c.trust(pub)
		c.tty = tty
		env := c.environ()
		return c, env, env.Stdout.(*bytes.Buffer), env.Stderr.(*bytes.Buffer)
	}

	t.Run("prints on stderr and nothing on stdout", func(t *testing.T) {
		before := host.requests()
		_, env, out, errb := mk(t, true)
		commands.StartUpdateNotice(context.Background(), env, "knowledge")()
		if !strings.Contains(errb.String(), "2026.12.1") || out.Len() != 0 {
			t.Fatalf("stderr %q stdout %q", errb.String(), out.String())
		}
		if host.requests() != before+1 {
			t.Fatalf("requests %d -> %d", before, host.requests())
		}
		// Same cache, second run: repeats without a new request.
		_, env2, _, err2 := mk(t, true)
		env2.Getenv = env.Getenv
		commands.StartUpdateNotice(context.Background(), env2, "knowledge")()
		if !strings.Contains(err2.String(), "2026.12.1") || host.requests() != before+1 {
			t.Fatalf("repeat: %q, requests %d", err2.String(), host.requests())
		}
	})

	for name, setup := range map[string]struct {
		tty   bool
		extra []string
		cmd   string
	}{
		"not a terminal": {false, nil, "knowledge"},
		"CI":             {true, []string{"CI", "true"}, "knowledge"},
		"opt-out":        {true, []string{"NO_UPDATE_NOTIFIER", "1"}, "knowledge"},
		"do not track":   {true, []string{"DO_NOT_TRACK", "1"}, "knowledge"},
		"offline":        {true, []string{datasync.EnvOffline, "1"}, "knowledge"},
		"data command":   {true, nil, "data"},
		"version":        {true, nil, "version"},
		"feedback":       {true, nil, "feedback"},
	} {
		t.Run("silent: "+name, func(t *testing.T) {
			before := host.requests()
			_, env, _, errb := mk(t, setup.tty, setup.extra...)
			commands.StartUpdateNotice(context.Background(), env, setup.cmd)()
			if errb.Len() != 0 || host.requests() != before {
				t.Fatalf("stderr %q, requests %d -> %d", errb.String(), before, host.requests())
			}
		})
	}

	t.Run("setting off", func(t *testing.T) {
		before := host.requests()
		c, env, _, errb := mk(t, true)
		c.do("data", "notice", "off")
		commands.StartUpdateNotice(context.Background(), env, "knowledge")()
		if errb.Len() != 0 || host.requests() != before {
			t.Fatalf("stderr %q", errb.String())
		}
	})

	t.Run("placeholder build without keys never contacts anything", func(t *testing.T) {
		before := host.requests()
		c := newCLI(t, datasync.EnvDataURL, host.URL)
		c.tty = true
		env := c.environ()
		commands.StartUpdateNotice(context.Background(), env, "knowledge")()
		if host.requests() != before || env.Stderr.(*bytes.Buffer).Len() != 0 {
			t.Fatal("contacted a host with no key to verify against")
		}
	})
}

func TestActiveKnowledgeUsesTheCacheAndFallsBack(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	host := newPlainHost(t)
	host.publish(makePkg(t, treeRev(t, 3), "2026.12.3", sk, nil))
	c := newCLI(t, datasync.EnvDataURL, host.URL)
	c.trust(pub)

	read := func() (string, string) {
		env := c.environ()
		fsys := commands.ActiveKnowledge(env)
		b, err := fs.ReadFile(fsys, "signals.json")
		if err != nil {
			t.Fatal(err)
		}
		return string(b), env.Stderr.(*bytes.Buffer).String()
	}
	base, errs := read()
	if errs != "" {
		t.Fatalf("stderr %q", errs)
	}
	if code, _, e := c.do("data", "update"); code != 0 {
		t.Fatalf("update failed: %s", e)
	}
	updated, _ := read()
	if updated == base || !strings.HasPrefix(updated, base) {
		t.Fatal("ActiveKnowledge did not return the installed data")
	}
	// Damage the cache: fall back to the baseline and say so on stderr.
	cache := c.env["ENCRYP_CACHE_DIR"]
	bf := filepath.Join(cache, "data", "bundles", "2026.12.3", "bundle.json")
	b, _ := os.ReadFile(bf)
	b[len(b)/2] ^= 1
	_ = os.WriteFile(bf, b, 0o600)
	after, warn := read()
	if after != base || !strings.Contains(warn, "warning") {
		t.Fatalf("damaged cache: baseline used=%v, stderr %q", after == base, warn)
	}
	if want, _ := fs.ReadFile(data.Knowledge(), "signals.json"); string(want) != after {
		t.Fatal("fallback is not the embedded baseline")
	}
}
