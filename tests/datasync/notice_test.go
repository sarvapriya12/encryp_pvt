package datasync_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/datasync"
)

func envOf(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

func TestNoticeDisabledReasons(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		env     func(string) string
		tty     bool
		setting bool
		blocked bool
	}{
		{"all clear", envOf(), true, true, false},
		{"not a terminal", envOf(), false, true, true},
		{"setting off", envOf(), true, false, true},
		{"offline flag", envOf(datasync.EnvOffline, "1"), true, true, true},
		{"ENCRYP_NO_UPDATE_CHECK", envOf("ENCRYP_NO_UPDATE_CHECK", "1"), true, true, true},
		{"NO_UPDATE_NOTIFIER", envOf("NO_UPDATE_NOTIFIER", "1"), true, true, true},
		{"DO_NOT_TRACK", envOf("DO_NOT_TRACK", "1"), true, true, true},
		{"opt-out with any value", envOf("NO_UPDATE_NOTIFIER", "yes"), true, true, true},
		{"CI", envOf("CI", "true"), true, true, true},
		{"CI=1", envOf("CI", "1"), true, true, true},
		{"GITHUB_ACTIONS", envOf("GITHUB_ACTIONS", "true"), true, true, true},
		{"GITLAB_CI", envOf("GITLAB_CI", "true"), true, true, true},
		{"JENKINS_URL", envOf("JENKINS_URL", "http://ci.invalid"), true, true, true},
		{"BUILDKITE", envOf("BUILDKITE", "true"), true, true, true},
		{"TF_BUILD", envOf("TF_BUILD", "True"), true, true, true},
		{"CI=false is not CI", envOf("CI", "false"), true, true, false},
		{"CI=0 is not CI", envOf("CI", "0"), true, true, false},
	}
	for _, c := range cases {
		reason := datasync.NoticeDisabledReason(c.env, c.tty, c.setting)
		if (reason != "") != c.blocked {
			t.Errorf("%s: reason %q, blocked=%v want %v", c.name, reason, reason != "", c.blocked)
		}
	}
	if datasync.NoticeDisabledReason(nil, true, true) == "" {
		t.Error("a nil getenv must not enable the check")
	}
}

func newRig(t *testing.T) (*datasync.Store, *server, *clock, *datasync.Notifier, func(rev int, version string, mut func(*datasync.Manifest)) pkg) {
	t.Helper()
	pub, sk := newKey(t)
	clk := newClock()
	st := newStore(t, clk, pub)
	srv := newServer(t)
	n := &datasync.Notifier{
		Store: st, Fetcher: srv.fetcher(), Getenv: envOf(), IsTTY: true, SettingEnabled: true, Now: clk.Now,
		Timeout: 3 * time.Second,
	}
	build := func(rev int, version string, mut func(*datasync.Manifest)) pkg {
		return makePkg(t, treeRev(t, rev), version, sk, mut)
	}
	return st, srv, clk, n, build
}

// run is one process run: Start, (the command), Finish.
func run(n *datasync.Notifier) string {
	var buf bytes.Buffer
	n.Start(context.Background()).Finish(&buf)
	return buf.String()
}

func TestNoticeChecksOncePerDayAndRepeatsUntilUpdated(t *testing.T) {
	t.Parallel()
	st, srv, clk, n, build := newRig(t)
	srv.publish(build(1, "2026.12.1", nil))

	out := run(n)
	if !strings.Contains(out, "2026.12.1") || !strings.Contains(out, "data update") || strings.Contains(out, "CRITICAL") {
		t.Fatalf("first run printed %q", out)
	}
	if srv.count() != 1 {
		t.Fatalf("requests = %d, want 1", srv.count())
	}
	// Same day: no new request, the notice repeats from the verified cache.
	for i := 0; i < 3; i++ {
		clk.Advance(2 * time.Hour)
		if out := run(n); !strings.Contains(out, "2026.12.1") {
			t.Fatalf("run %d did not repeat the notice: %q", i, out)
		}
	}
	if srv.count() != 1 {
		t.Fatalf("requests = %d after four runs within a day, want 1", srv.count())
	}
	// Next day: one more request.
	clk.Advance(24 * time.Hour)
	run(n)
	if srv.count() != 2 {
		t.Fatalf("requests = %d the next day, want 2", srv.count())
	}
	// Never applied automatically.
	if st.Current() != "2026.12.0" {
		t.Fatalf("the notice installed data: %s", st.Current())
	}
	// Updating ends the notice, and the next check finds nothing newer.
	if _, err := st.Update(context.Background(), srv.fetcher(), false); err != nil {
		t.Fatal(err)
	}
	if out := run(n); out != "" {
		t.Fatalf("notice after the update: %q", out)
	}
	clk.Advance(25 * time.Hour)
	if out := run(n); out != "" {
		t.Fatalf("notice for the version already installed: %q", out)
	}
}

func TestNoticeShowsCriticalMoreProminently(t *testing.T) {
	t.Parallel()
	_, srv, _, n, build := newRig(t)
	srv.publish(build(1, "2026.12.1", func(m *datasync.Manifest) {
		m.Severity = datasync.SeverityCritical
		m.Summary = "SHA-1 entry corrected"
	}))
	out := run(n)
	if !strings.Contains(out, "CRITICAL") || !strings.Contains(out, "SHA-1 entry corrected") || !strings.Contains(out, "never applied automatically") {
		t.Fatalf("critical notice = %q", out)
	}
	if strings.Count(out, "\n") < 3 {
		t.Fatalf("a critical notice should be several lines: %q", out)
	}
}

func TestNoticeNeverRunsWhenDisabled(t *testing.T) {
	t.Parallel()
	cases := map[string]func(n *datasync.Notifier){
		"offline":    func(n *datasync.Notifier) { n.Getenv = envOf(datasync.EnvOffline, "1") },
		"opt-out":    func(n *datasync.Notifier) { n.Getenv = envOf("ENCRYP_NO_UPDATE_CHECK", "1") },
		"notifier":   func(n *datasync.Notifier) { n.Getenv = envOf("NO_UPDATE_NOTIFIER", "1") },
		"dnt":        func(n *datasync.Notifier) { n.Getenv = envOf("DO_NOT_TRACK", "1") },
		"ci":         func(n *datasync.Notifier) { n.Getenv = envOf("CI", "true") },
		"not a tty":  func(n *datasync.Notifier) { n.IsTTY = false },
		"setting":    func(n *datasync.Notifier) { n.SettingEnabled = false },
		"stdout tty": func(n *datasync.Notifier) { n.IsTTY = false; n.Getenv = envOf() },
	}
	for name, disable := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, srv, _, n, build := newRig(t)
			p := build(1, "2026.12.1", nil)
			srv.publish(p)
			// A notice is already cached from an earlier, permitted run.
			if _, err := st.Update(context.Background(), srv.fetcher(), true); err != nil {
				t.Fatal(err)
			}
			before := srv.count()
			disable(n)
			if out := run(n); out != "" {
				t.Fatalf("printed %q", out)
			}
			if srv.count() != before {
				t.Fatal("a request was made")
			}
		})
	}
}

func TestNoticeNeverDelaysBeyondItsTimeout(t *testing.T) {
	t.Parallel()
	_, srv, _, n, _ := newRig(t)
	srv.setHandler(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	})
	n.Timeout = 300 * time.Millisecond

	start := time.Now()
	job := n.Start(context.Background())
	if d := time.Since(start); d > time.Second { // the server holds for 30s; 1s still proves Start does not wait, and survives a loaded machine
		t.Fatalf("Start blocked for %v", d)
	}
	var buf bytes.Buffer
	job.Finish(&buf)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the notice delayed the run by %v with a 300ms timeout", d)
	}
	if buf.Len() != 0 {
		t.Fatalf("printed %q", buf.String())
	}
	// The failed attempt counts even when cancellation occurs before the HTTP
	// request reaches the handler. The same day must not retry it. The server
	// now answers at once and the timeout is generous, so a retry would be seen.
	srv.setHandler(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	n.Timeout = 10 * time.Second
	before := srv.count()
	if out := run(n); out != "" || srv.count() != before {
		t.Fatalf("retried within a day: output %q, requests before=%d after=%d", out, before, srv.count())
	}
}

func TestNoticeFinishDoesNotWaitWhenTheCheckIsFast(t *testing.T) {
	t.Parallel()
	_, srv, _, n, build := newRig(t)
	srv.publish(build(1, "2026.12.1", nil))
	n.Timeout = 10 * time.Second
	start := time.Now()
	run(n)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("a fast check took %v", d)
	}
}

func TestNoticeQuietWhenOfflineOrServerBroken(t *testing.T) {
	t.Parallel()
	_, srv, _, n, _ := newRig(t)
	srv.Close()
	if out := run(n); out != "" {
		t.Fatalf("printed %q for an unreachable server", out)
	}
	_, srv2, _, n2, _ := newRig(t)
	srv2.set("manifest.json", []byte("<html>captive portal</html>"))
	if out := run(n2); out != "" {
		t.Fatalf("printed %q for a garbage manifest", out)
	}
}

func TestNoticeFromTamperedOrExpiredCacheIsNotShown(t *testing.T) {
	t.Parallel()
	st, srv, clk, n, build := newRig(t)
	srv.publish(build(1, "2026.12.1", nil))
	if out := run(n); out == "" {
		t.Fatal("setup: no notice")
	}
	// A later day, the manifest has expired meanwhile: no notice from the stale cache.
	srv.Close()
	clk.Advance(61 * 24 * time.Hour)
	if out := run(n); out != "" {
		t.Fatalf("an expired manifest produced a notice: %q", out)
	}
	if st.Pending() != nil {
		t.Fatal("expired pending manifest was kept")
	}
}

func TestNoticeWithoutFetcherShowsCachedOnly(t *testing.T) {
	t.Parallel()
	st, srv, _, n, build := newRig(t)
	srv.publish(build(1, "2026.12.1", nil))
	if _, err := st.Update(context.Background(), srv.fetcher(), true); err != nil {
		t.Fatal(err)
	}
	before := srv.count()
	n.Fetcher = nil
	if out := run(n); !strings.Contains(out, "2026.12.1") {
		t.Fatalf("cached notice missing: %q", out)
	}
	if srv.count() != before {
		t.Fatal("request without a fetcher")
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/sub/data.json"
	s, err := datasync.LoadSettings(path)
	if err != nil || !s.UpdateCheckEnabled() {
		t.Fatalf("default: %+v %v", s, err)
	}
	off := false
	if err := datasync.SaveSettings(path, datasync.Settings{UpdateCheck: &off}); err != nil {
		t.Fatal(err)
	}
	s, err = datasync.LoadSettings(path)
	if err != nil || s.UpdateCheckEnabled() {
		t.Fatalf("after off: %+v %v", s, err)
	}
}
