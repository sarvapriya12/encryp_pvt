package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/datasync"
	"encrypinv/internal/selfupdate"
)

func signedRelease(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rel := selfupdate.Release{Version: "1.0.0", Required: true, Summary: "test", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(24 * time.Hour)}
	for _, p := range [][2]string{{"linux", "amd64"}, {"windows", "amd64"}} {
		rel.Assets = append(rel.Assets, selfupdate.Asset{OS: p[0], Arch: p[1], Name: selfupdate.AssetName(p[0], p[1]), SHA256: strings.Repeat("a", 64), Size: 10})
	}
	raw, err := selfupdate.Sign(rel, datasync.Signer{Label: "primary", Key: priv})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCompatAcceptsTheShapeOlderAppsReadAndRejectsExtraFields(t *testing.T) {
	raw := signedRelease(t)
	if err := checkCompat(raw); err != nil {
		t.Fatalf("the shape the release tool writes must pass: %v", err)
	}
	var env map[string]any
	json.Unmarshal(raw, &env)
	pay, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
	var p map[string]any
	json.Unmarshal(pay, &p)
	p["channel"] = "beta" // a new field an old app would reject
	pay, _ = json.Marshal(p)
	env["payload"] = base64.StdEncoding.EncodeToString(pay)
	bad, _ := json.Marshal(env)
	if err := checkCompat(bad); err == nil || !strings.Contains(err.Error(), "channel") {
		t.Fatalf("an extra payload field must be refused and named, got %v", err)
	}
	env["extra"] = 1
	bad, _ = json.Marshal(env)
	if err := checkCompat(bad); err == nil {
		t.Fatal("an extra envelope field must be refused")
	}
}

func TestRulesExcludePathsAndFolders(t *testing.T) {
	r := parseRules("# c\nSECRET.md\ndocs/history/\n\ndeny: Secret\n")
	for p, want := range map[string]bool{
		"SECRET.md": true, "docs/history/a/b.md": true, "docs/historyx": false, "docs/README.md": false,
		".publish-exclude": true, "sub/SECRET.md": false,
	} {
		if got := r.excluded(p); got != want {
			t.Errorf("excluded(%q) = %v, want %v", p, got, want)
		}
	}
	if len(r.deny) != 1 || r.deny[0] != "secret" {
		t.Errorf("deny words = %v", r.deny)
	}
}

func tarOf(t *testing.T, files map[string]string) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for n, c := range files {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(c))
	}
	tw.Close()
	return bytes.NewReader(buf.Bytes())
}

func TestUntarSkipsExcludedAndUnsafeNames(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "out")
	r := parseRules("private/\n")
	err := untar(tarOf(t, map[string]string{"ok/a.txt": "a", "private/b.txt": "b", "../evil.txt": "x", "/abs.txt": "x", "c:/win.txt": "x"}), dst, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "ok", "a.txt")); err != nil {
		t.Errorf("a normal file must be written: %v", err)
	}
	for _, p := range []string{"private/b.txt", "../evil.txt", "evil.txt", "abs.txt", "win.txt"} {
		if _, err := os.Stat(filepath.Join(dst, filepath.FromSlash(p))); err == nil {
			t.Errorf("%s must not be written", p)
		}
	}
}

func TestCheckCleanRefusesKeysSecretsAndDeniedWords(t *testing.T) {
	r := parseRules("deny: forbidden\n")
	for name, files := range map[string]map[string]string{
		"key":    {"keys/primary.pem": "x"},
		"env":    {".env": "TOKEN=1"},
		"word":   {"docs/a.md": "has a Forbidden word"},
		"inname": {"forbidden/a.md": "fine"},
	} {
		dir := t.TempDir()
		for n, c := range files {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o755)
			os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644)
		}
		if err := checkClean(dir, r); err == nil {
			t.Errorf("%s: a tree with this must be refused", name)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ok.md"), []byte("all fine"), 0o644)
	os.WriteFile(filepath.Join(dir, ".env.example"), []byte("TOKEN="), 0o644) // a template is not a secret
	os.MkdirAll(filepath.Join(dir, "tests", "testdata"), 0o755)
	os.WriteFile(filepath.Join(dir, "tests", "testdata", ".env"), []byte("FAKE=1"), 0o644) // scanner fixtures hold fake secrets on purpose
	if err := checkClean(dir, r); err != nil {
		t.Errorf("a clean tree must pass: %v", err)
	}
}

func TestCurlQuoteEscapesWhatBreaksAConfigString(t *testing.T) {
	if got, want := curlQuote("a\"b\\c\nd"), `"a\"b\\c\nd"`; got != want {
		t.Errorf("curlQuote = %s, want %s", got, want)
	}
}

func TestDaysLeftRoundsDown(t *testing.T) {
	now := time.Now()
	if d := daysLeft(now.Add(10*24*time.Hour+time.Hour), now); d != 10 {
		t.Errorf("daysLeft = %d, want 10", d)
	}
	if d := daysLeft(now.Add(-time.Hour), now); d > 0 {
		t.Errorf("an expired file must not report positive days, got %d", d)
	}
}

func TestPruneOldestKeepsTheNewest(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"1-a", "2-b", "3-c", "4-d"} {
		os.Mkdir(filepath.Join(dir, n), 0o755)
	}
	pruneOldest(dir, 2)
	if es, _ := os.ReadDir(dir); len(es) != 2 || es[0].Name() != "3-c" || es[1].Name() != "4-d" {
		t.Fatalf("kept %v", es)
	}
}

// The push puts a commit and the tag on top of the public repo, and a second release adds to it (no rewrite).
func TestPushAddsForwardOnlyCommitsAndTags(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	bare := filepath.Join(t.TempDir(), "public.git")
	if out, err := exec.Command("git", "init", "--bare", "--quiet", "--initial-branch=main", bare).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Setenv("PUBLIC_GIT_NAME", "Tester")
	t.Setenv("PUBLIC_GIT_EMAIL", "tester@example.invalid")
	a := &app{cfg: config{State: t.TempDir(), PublicRepo: bare}, log: &bytes.Buffer{}, ctx: context.Background()}
	for i, v := range []string{"1.0.0", "1.1.0"} {
		tree := t.TempDir()
		os.WriteFile(filepath.Join(tree, "a.txt"), []byte(v), 0o644)
		if err := a.push(tree, v); err != nil {
			t.Fatalf("push %d: %v\n%s", i, err, a.log.(*bytes.Buffer))
		}
	}
	count, err := exec.Command("git", "-C", bare, "rev-list", "--count", "main").Output()
	if err != nil || strings.TrimSpace(string(count)) != "2" {
		t.Fatalf("the public repo must have 2 commits, got %q (%v)", count, err)
	}
	tags, _ := exec.Command("git", "-C", bare, "tag", "--list").Output()
	if got := strings.Fields(string(tags)); len(got) != 2 || got[0] != "v1.0.0" || got[1] != "v1.1.0" {
		t.Fatalf("tags = %v", got)
	}
	author, _ := exec.Command("git", "-C", bare, "log", "-1", "--format=%an <%ae>").Output()
	if !strings.Contains(string(author), "Tester") {
		t.Errorf("author = %q", author)
	}
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-c", "user.name=T", "-c", "user.email=t@example.invalid"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// A tag on a feature-branch commit must never be published; only commits that are part of main are.
func TestRequireOnMainRefusesCommitsOutsideMain(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q", "--initial-branch=main")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("1"), 0o644)
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "one")
	a := &app{cfg: config{MainRef: "refs/remotes/origin/main"}, log: &bytes.Buffer{}, ctx: context.Background()}
	if err := a.requireOnMain(dir); err == nil || !strings.Contains(err.Error(), "cannot find") {
		t.Fatalf("without the main branch fetched the check must say so, got %v", err)
	}
	gitIn(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD") // main as the server sees it
	if err := a.requireOnMain(dir); err != nil {
		t.Fatalf("a commit that is main itself must pass: %v", err)
	}
	gitIn(t, dir, "switch", "-q", "-c", "feature")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("2"), 0o644)
	gitIn(t, dir, "commit", "-q", "-am", "unreviewed")
	if err := a.requireOnMain(dir); err == nil || !strings.Contains(err.Error(), "not on") {
		t.Fatalf("a commit that is not on main must be refused, got %v", err)
	}
	gitIn(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD") // the pull request is merged
	if err := a.requireOnMain(dir); err != nil {
		t.Fatalf("once merged into main it must pass: %v", err)
	}
}

// shipFixture is a server state with one saved earlier deployment and a staged new one.
func shipFixture(t *testing.T) (a *app, staging, snap string, deployed *[]string) {
	t.Helper()
	state := t.TempDir()
	snap = filepath.Join(state, "releases", "20260101-000000-release-0.5.0")
	os.MkdirAll(snap, 0o755)
	os.WriteFile(filepath.Join(snap, "VERSION"), []byte("0.5.0\n"), 0o644)
	os.MkdirAll(filepath.Join(state, "site"), 0o755)
	os.WriteFile(filepath.Join(state, "site", "VERSION"), []byte("0.5.0\n"), 0o644)
	staging = filepath.Join(state, "staging")
	os.MkdirAll(staging, 0o755)
	os.WriteFile(filepath.Join(staging, "VERSION"), []byte("0.6.0\n"), 0o644)
	var calls []string
	a = &app{cfg: config{State: state, Project: "p", Base: "https://example.invalid"}, log: &bytes.Buffer{}, ctx: context.Background(),
		tries: 2, retry: time.Millisecond, deployFn: func(dir string) error { calls = append(calls, dir); return nil }, verifiedDir: staging}
	return a, staging, snap, &calls
}

func TestShipPutsTheLastDeploymentBackWhenTheLiveCheckFails(t *testing.T) {
	a, staging, snap, deployed := shipFixture(t)
	err := a.ship(".", "release-0.6.0", staging, "abc", "0.6.0", "s", false, func() error { return errors.New("live files differ") }, nil)
	if err == nil || !strings.Contains(err.Error(), "live files differ") {
		t.Fatalf("a failed live check must fail the release, got %v", err)
	}
	if len(*deployed) != 2 || (*deployed)[0] != staging || (*deployed)[1] != snap {
		t.Fatalf("deployments = %v, want the new one and then the saved earlier one", *deployed)
	}
	if b, _ := os.ReadFile(filepath.Join(a.cfg.State, "site", "VERSION")); string(b) != "0.5.0\n" {
		t.Errorf("the server's copy of the live site must stay at 0.5.0, got %q", b)
	}
}

func TestShipPutsTheLastDeploymentBackWhenTheUpdateTestFails(t *testing.T) {
	a, staging, snap, deployed := shipFixture(t)
	err := a.ship(".", "release-0.6.0", staging, "abc", "0.6.0", "s", false, func() error { return nil }, func() error { return errors.New("app could not update") })
	if err == nil || len(*deployed) != 2 || (*deployed)[1] != snap {
		t.Fatalf("a failed update test must roll back: err=%v deployed=%v", err, *deployed)
	}
}

func TestShipKeepsTheNewDeploymentWhenEverythingPasses(t *testing.T) {
	a, staging, _, deployed := shipFixture(t)
	if err := a.ship(".", "release-0.6.0", staging, "abc", "0.6.0", "s", false, func() error { return nil }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(*deployed) != 1 {
		t.Fatalf("one deployment expected, got %v", *deployed)
	}
	if b, _ := os.ReadFile(filepath.Join(a.cfg.State, "site", "VERSION")); string(b) != "0.6.0\n" {
		t.Errorf("the server's copy of the live site must move to 0.6.0, got %q", b)
	}
	if snaps := snapshots(a.cfg.State); len(snaps) != 2 {
		t.Errorf("the new deployment must be saved next to the old one, have %v", snaps)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.State, "audit", "release-0.6.0.json")); err != nil {
		t.Errorf("an audit record must be written: %v", err)
	}
}

func TestUpdateTestIsSkippedWhenTheKeyIsNotOneTheAppsTrust(t *testing.T) {
	a := &app{cfg: config{Key: filepath.Join(t.TempDir(), "missing.pem")}, log: &bytes.Buffer{}, ctx: context.Background()}
	if err := a.updateTest(t.TempDir(), "0.6.0"); err != nil {
		t.Fatalf("a rehearsal with throwaway keys must skip the update test, got %v", err)
	}
	if !strings.Contains(a.log.(*bytes.Buffer).String(), "skipped") {
		t.Error("the skip must be logged")
	}
}

func TestFmtDuration(t *testing.T) {
	for sec, want := range map[int]string{5: "5s", 59: "59s", 60: "1m 00s", 134: "2m 14s", 3600: "1h 00m", 7380: "2h 03m"} {
		if got := fmtDuration(sec); got != want {
			t.Errorf("fmtDuration(%d) = %q, want %q", sec, got, want)
		}
	}
}

// Run records list newest first with their times and results, and the weekly summary reads them.
func TestRunRecordsListNewestFirstWithTimes(t *testing.T) {
	a := &app{cfg: config{State: t.TempDir()}, log: &bytes.Buffer{}, ctx: context.Background()}
	a.started = time.Now().Add(-90 * time.Second)
	a.runVersion, a.runCommit = "0.6.0", "0123456789abcdef"
	a.recordRun("release", errors.New("gates: tests failed\nmore detail"))
	a.started = time.Now().Add(-10 * time.Second)
	a.runVersion = "0.6.1"
	a.recordRun("release", nil)
	runs := a.recentRuns(10)
	if len(runs) != 2 || runs[0].Version != "0.6.1" || runs[1].Version != "0.6.0" {
		t.Fatalf("runs = %+v, want newest first", runs)
	}
	if !runs[0].OK || runs[0].Duration != "10s" {
		t.Errorf("newest run = %+v", runs[0])
	}
	if runs[1].OK || runs[1].Duration != "1m 30s" || runs[1].Error != "gates: tests failed" || runs[1].Commit != "0123456789" {
		t.Errorf("failed run = %+v (only the first line of the error is kept)", runs[1])
	}
	if line := summaryLine(runs[1]); !strings.Contains(line, "FAILED") || !strings.Contains(line, "1m 30s") {
		t.Errorf("summary line = %q", line)
	}
}

func TestNotifyIsQuietWithoutAWebhookAndTestRefusesToRun(t *testing.T) {
	a := &app{log: &bytes.Buffer{}, ctx: context.Background()}
	if err := a.send("", "x"); err != nil {
		t.Errorf("no webhook set is not an error: %v", err)
	}
	if err := a.notifyTest(); err == nil {
		t.Error("notify-test must say when no webhook is set")
	}
}

func TestAFailedSendNeverShowsTheWebhookAddress(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	a := &app{log: &bytes.Buffer{}, ctx: context.Background()}
	hook := "http://127.0.0.1:1/api/webhooks/1/SECRETTOKEN"
	err := a.send(hook, "hello")
	if err == nil {
		t.Fatal("a send to a closed port must fail")
	}
	if strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Errorf("the error shows the webhook: %v", err)
	}
}

// Before anything is published the scheduled check must stay quiet: no network, no alert.
func TestScheduledStatusIsQuietWhenNothingWasPublishedYet(t *testing.T) {
	a := &app{cfg: config{State: t.TempDir(), Base: "https://nothing-here.invalid", AlertHook: "http://127.0.0.1:1/never"}, log: &bytes.Buffer{}, ctx: context.Background()}
	if err := a.status([]string{"-notify"}); err != nil {
		t.Fatalf("the check must pass quietly, got %v", err)
	}
	if strings.Contains(a.log.(*bytes.Buffer).String(), "discord") {
		t.Error("nothing may be sent to Discord")
	}
}

func TestDiscordMessagesNameTheStepsTheReasonAndTheLiveState(t *testing.T) {
	a := &app{cfg: config{Base: "https://oss.example", Hook: "http://hook.invalid/SECRETTOKEN"}, log: &bytes.Buffer{}, ctx: context.Background(), started: time.Now().Add(-125 * time.Second)}
	a.teeTail()
	a.logf("$ go test ./...")
	_ = a.timed("Tests", func() error { return nil })
	_ = a.timed("Update test", func() error { a.markSkipped("rehearsal keys"); return nil })
	failure := errors.New("deploy: wrangler exited 1\nsecond line")
	_ = a.timed("Deploy", func() error { return failure })

	start := a.startMessage("Release", "0.6.0", "0123456789abcdef")
	for _, want := range []string{"Release 0.6.0 started", "0123456789", "https://oss.example", "only if everything passed"} {
		if !strings.Contains(start, want) {
			t.Errorf("start message lacks %q:\n%s", want, start)
		}
	}

	msg := a.failureMessage("Deploy", failure)
	for _, want := range []string{"failed at: Deploy", "2m 05s", "wrangler exited 1", "nothing was deployed", symOK + " Tests", symSkip + " Update test", "rehearsal keys", symFail + " Deploy", "Last log lines", "### Reason", "### Live site"} {
		if !strings.Contains(msg, want) {
			t.Errorf("failure message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "second line") {
		t.Error("only the first line of the error belongs in the message")
	}
	a.deployed = true
	if m := a.failureMessage("Live check", failure); !strings.Contains(m, "run `publish rollback`") && !strings.Contains(m, "Run `publish rollback`") {
		t.Errorf("a deployed, not rolled back failure must tell what to do:\n%s", m)
	}
	a.rolledBack = true
	if m := a.failureMessage("Live check", failure); !strings.Contains(m, "previous deployment was put back") {
		t.Errorf("a rolled back failure must say so:\n%s", m)
	}
	ok := a.successMessage("release-0.6.0", "Faster scans", "0123456789abcdef")
	for _, want := range []string{"release-0.6.0 is live", "Faster scans", "https://oss.example", symOK + " Tests", "### Steps"} {
		if !strings.Contains(ok, want) {
			t.Errorf("success message lacks %q:\n%s", want, ok)
		}
	}
	if strings.Contains(start+msg+ok, "SECRETTOKEN") {
		t.Error("a message contains the webhook")
	}
	for _, m := range []string{start, msg, ok} {
		for _, r := range m {
			if r >= 0x1F000 || r == 0x2705 || r == 0x274C || r == 0x26AA || r == 0xFE0F {
				t.Errorf("no emoji in Discord messages: %q", r)
			}
		}
	}
	if len(msg) > 2000 || len(ok) > 2000 {
		t.Errorf("a Discord message must stay under 2000 characters: %d and %d", len(msg), len(ok))
	}
}

// A commit that already carries an older release tag can still be released under a new tag.
func TestPreflightAcceptsTheWantedTagAmongSeveral(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q", "--initial-branch=main")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("1"), 0o644)
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "one")
	gitIn(t, dir, "tag", "-a", "v0.5.4", "-m", "older release")
	gitIn(t, dir, "tag", "-a", "v0.5.5", "-m", "this release")
	a := &app{log: &bytes.Buffer{}, ctx: context.Background()}
	tags, err := a.out(dir, "git", "tag", "--points-at", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if !hasLine(tags, "v0.5.5") || !hasLine(tags, "v0.5.4") {
		t.Errorf("both tags must be found, got %q", tags)
	}
	if hasLine(tags, "v0.5") || hasLine(tags, "v0.5.55") {
		t.Errorf("a tag must match as a whole name, got %q", tags)
	}
}
