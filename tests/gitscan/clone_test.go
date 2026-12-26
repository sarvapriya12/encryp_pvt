package gitscan_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/gitscan"
)

const secretToken = "ghp_SECRETsecretSECRET0123456789abcd"

func mustRepo(t *testing.T, link string) gitscan.Repo {
	t.Helper()
	r, err := gitscan.ParseURL(link)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func indexOf(args []string, want string) int {
	for i, a := range args {
		if a == want {
			return i
		}
	}
	return -1
}

func TestCloneArgumentsAreHardened(t *testing.T) {
	t.Parallel()
	c := &gitscan.Cloner{}
	for _, link := range []string{"https://github.com/o/r", "https://github.com/o/r/tree/dev"} {
		repo := mustRepo(t, link)
		args := c.CloneArgsFor(repo, filepath.Join("clones", "0123456789abcdef"))
		joined := " " + strings.Join(args, " ") + " "
		for _, want := range []string{
			"-c core.hooksPath=", "-c protocol.file.allow=never", "-c protocol.ext.allow=never",
			"-c protocol.allow=never", "-c protocol.https.allow=always", "-c core.fsmonitor=false",
			"-c filter.lfs.smudge= ", "-c filter.lfs.required=false", "-c credential.helper= ",
			"-c core.symlinks=false", " clone ", " --depth 1 ", " --no-tags ", " --single-branch ",
			" --no-recurse-submodules ", " --template=",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: argument list lacks %q:\n%v", link, want, args)
			}
		}
		// the URL comes after "--", rebuilt from the parts, and nothing user-made precedes it as an option
		dd := indexOf(args, "--")
		if dd < 0 || dd+1 >= len(args) || args[dd+1] != "https://github.com/o/r.git" {
			t.Errorf("%s: no -- before the rebuilt URL: %v", link, args)
		}
		if repo.Branch != "" && indexOf(args, "--branch=dev") < 0 {
			t.Errorf("branch missing from %v", args)
		}
		if repo.Branch != "" && indexOf(args, "--branch=dev") > dd {
			t.Errorf("--branch must come before --: %v", args)
		}
		// the hooks folder must not be one that exists
		for _, a := range args {
			if p, ok := strings.CutPrefix(a, "core.hooksPath="); ok {
				if _, err := os.Stat(p); err == nil {
					t.Errorf("hooks path %q exists", p)
				}
			}
		}
	}
}

func TestCheckArgumentsGuardTheURL(t *testing.T) {
	t.Parallel()
	c := &gitscan.Cloner{}
	args := c.CheckArgs(mustRepo(t, "https://github.com/o/r"))
	dd := indexOf(args, "--")
	if indexOf(args, "ls-remote") < 0 || dd < 0 || args[dd+1] != "https://github.com/o/r.git" {
		t.Fatalf("check arguments: %v", args)
	}
	if indexOf(args, "-c") < 0 || indexOf(args, "protocol.allow=never") < 0 {
		t.Fatalf("check is not limited to https: %v", args)
	}
}

func TestEnvironmentAndTokenPlacement(t *testing.T) {
	a := gitscan.TokenAuth(secretToken)
	env := gitscan.CloneEnv(&a)
	has := func(kv string) bool {
		for _, e := range env {
			if e == kv {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=1"} {
		if !has(want) {
			t.Errorf("environment lacks %s", want)
		}
	}
	// the token reaches git only inside GIT_CONFIG_VALUE_0, encoded, never plain and never in argv
	for _, e := range env {
		if strings.Contains(e, secretToken) {
			t.Errorf("token appears in plain text in %q", e[:12])
		}
	}
	if !has("GIT_CONFIG_KEY_0=http.https://github.com/.extraheader") {
		t.Error("token is not scoped to github.com")
	}
	repo := mustRepo(t, "https://github.com/o/r")
	c := &gitscan.Cloner{}
	for _, args := range [][]string{c.CloneArgsFor(repo, "x"), c.CheckArgs(repo)} {
		if strings.Contains(strings.Join(args, " "), secretToken) {
			t.Fatal("token in argv")
		}
	}
	// no token: no configuration injected, and inherited GIT_ variables are dropped
	t.Setenv("GIT_DIR", "/elsewhere")
	t.Setenv("GIT_ASKPASS", "/tmp/evil")
	for _, e := range gitscan.CloneEnv(nil) {
		if strings.HasPrefix(e, "GIT_DIR=") || strings.HasPrefix(e, "GIT_ASKPASS=") || strings.HasPrefix(e, "GIT_CONFIG_COUNT=") {
			t.Errorf("unexpected %q", e)
		}
	}
}

func TestPublicRepositoryNeedsNoLogin(t *testing.T) {
	c, clones := fakeCloner(t, gitscan.CredentialSource{Name: "x", Get: func(context.Context) (gitscan.Auth, bool) {
		t.Error("a public repository must not look for a login")
		return gitscan.Auth{}, false
	}})
	var stages []string
	cl, err := c.Fetch(context.Background(), "https://github.com/o/r", gitscan.Options{Progress: func(s string) { stages = append(stages, s) }})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(stages, ","); got != "Checking link,Cloning" {
		t.Errorf("stages = %s", got)
	}
	if !strings.HasPrefix(cl.Dir, clones) {
		t.Errorf("clone %q is not under %q", cl.Dir, clones)
	}
	if _, err := os.Stat(filepath.Join(cl.Dir, "a.py")); err != nil {
		t.Fatal(err)
	}
	if err := cl.Remove(); err != nil {
		t.Fatal(err)
	}
	if n := entries(t, clones); n != 0 {
		t.Errorf("%d folders left after Remove", n)
	}
}

func TestPrivateRepositoryAskForLoginThenToken(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log.txt")
	t.Setenv("GITSCAN_FAKE_TOKEN", secretToken)
	t.Setenv("GITSCAN_FAKE_LOG", log)
	var asked []string
	src := gitscan.CredentialSource{Name: "a saved login", Get: func(context.Context) (gitscan.Auth, bool) {
		asked = append(asked, "saved")
		return gitscan.Auth{}, false
	}}
	c, clones := fakeCloner(t, src)

	// no token and no usable saved login: the caller is told to ask for a token, and nothing is left on disk
	_, err := c.Fetch(context.Background(), "https://github.com/o/r", gitscan.Options{})
	var ge *gitscan.Error
	if !errors.As(err, &ge) || ge.Kind != gitscan.KindAuthRequired {
		t.Fatalf("err = %v", err)
	}
	if len(asked) != 1 {
		t.Errorf("saved logins asked %d times", len(asked))
	}
	if entries(t, clones) != 0 {
		t.Error("files left behind")
	}

	// a wrong token is refused with a message that does not contain it
	_, err = c.Fetch(context.Background(), "https://github.com/o/r", gitscan.Options{Token: "ghp_wrongwrongwrongwrong"})
	if !errors.As(err, &ge) || ge.Kind != gitscan.KindAuthRejected {
		t.Fatalf("wrong token: err = %v", err)
	}
	if strings.Contains(err.Error(), "wrongwrong") {
		t.Errorf("message shows the token: %v", err)
	}
	// text that is not a token is refused without calling git with it
	_, err = c.Fetch(context.Background(), "https://github.com/o/r", gitscan.Options{Token: "not a token"})
	if !errors.As(err, &ge) || ge.Kind != gitscan.KindAuthRejected {
		t.Fatalf("bad shape: err = %v", err)
	}

	// the right token clones
	cl, err := c.Fetch(context.Background(), "https://github.com/o/r", gitscan.Options{Token: secretToken})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Remove()
	b, _ := os.ReadFile(log)
	lines := string(b)
	for _, l := range strings.Split(lines, "\n") {
		if strings.HasPrefix(l, "ARGS") && (strings.Contains(l, secretToken) || strings.Contains(l, base64Of("x-access-token:"+secretToken))) {
			t.Errorf("token reached argv: %s", l)
		}
	}
	if !strings.Contains(lines, base64Of("x-access-token:"+secretToken)) {
		t.Error("the header never reached git; this test proves nothing")
	}
}

func TestSavedLoginIsUsedBeforeAsking(t *testing.T) {
	t.Setenv("GITSCAN_FAKE_TOKEN", secretToken)
	src := gitscan.CredentialSource{Name: "your GitHub CLI login", Get: func(context.Context) (gitscan.Auth, bool) {
		return gitscan.TokenAuth(secretToken), true
	}}
	c, _ := fakeCloner(t, src)
	var stages []string
	cl, err := c.Fetch(context.Background(), "https://github.com/o/r", gitscan.Options{Progress: func(s string) { stages = append(stages, s) }})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Remove()
	if !strings.Contains(strings.Join(stages, "|"), "using your GitHub CLI login") {
		t.Errorf("stages do not say a saved login is used: %v", stages)
	}
	for _, s := range stages {
		if strings.Contains(s, secretToken) {
			t.Error("a stage message contains the token")
		}
	}
}

func TestPlainFailures(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		kind       gitscan.Kind
		want       string
	}{
		{"not found", "missing", gitscan.KindNotFound, "was not found"},
		{"offline", "offline", gitscan.KindNetwork, "could not be reached"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GITSCAN_FAKE_MODE", tc.mode)
			c, clones := fakeCloner(t)
			_, err := c.Fetch(context.Background(), "https://github.com/o/r", gitscan.Options{})
			var ge *gitscan.Error
			if !errors.As(err, &ge) || ge.Kind != tc.kind || !strings.Contains(ge.Msg, tc.want) {
				t.Fatalf("err = %v", err)
			}
			if entries(t, clones) != 0 {
				t.Error("files left behind")
			}
		})
	}
}

func TestInvalidLinkNeverRunsGit(t *testing.T) {
	c := &gitscan.Cloner{GitPath: filepath.Join(t.TempDir(), "no-such-git")}
	_, err := c.Fetch(context.Background(), "https://evil.example/o/r", gitscan.Options{})
	var ge *gitscan.Error
	if !errors.As(err, &ge) || ge.Kind != gitscan.KindInvalid {
		t.Fatalf("err = %v", err)
	}
}

func TestOldGitCannotTakeAToken(t *testing.T) {
	t.Setenv("GITSCAN_FAKE_TOKEN", secretToken)
	t.Setenv("GITSCAN_FAKE_VERSION", "2.30.0")
	c, _ := fakeCloner(t)
	_, err := c.Fetch(context.Background(), "https://github.com/o/r", gitscan.Options{Token: secretToken})
	if err == nil || !strings.Contains(err.Error(), "Git 2.31 or newer") {
		t.Fatalf("err = %v", err)
	}
}

func TestGitMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	c := &gitscan.Cloner{ClonesDir: t.TempDir()}
	_, err := c.Fetch(context.Background(), "https://github.com/o/r", gitscan.Options{})
	var ge *gitscan.Error
	if !errors.As(err, &ge) || ge.Kind != gitscan.KindNoGit || !strings.Contains(ge.Msg, "git-scm.com") {
		t.Fatalf("err = %v", err)
	}
}

func TestCancelledFetchLeavesNothing(t *testing.T) {
	c, clones := fakeCloner(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Fetch(ctx, "https://github.com/o/r", gitscan.Options{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if entries(t, clones) != 0 {
		t.Error("files left behind")
	}
}

func TestCancelKillsARunningGit(t *testing.T) {
	t.Setenv("GITSCAN_FAKE_MODE", "hang")
	c, clones := fakeCloner(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	start := time.Now()
	_, err := c.Fetch(ctx, "https://github.com/o/r", gitscan.Options{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("cancel took %v; git was not stopped", took)
	}
	if entries(t, clones) != 0 {
		t.Error("files left behind")
	}
}

// ---- cleanup ----

func TestRemoveOnlyDeletesFoldersOfThisApp(t *testing.T) {
	var zero *gitscan.Clone
	if err := zero.Remove(); err != nil {
		t.Errorf("nil clone: %v", err)
	}
	if err := (&gitscan.Clone{}).Remove(); err == nil {
		t.Error("a clone with no folder must refuse to delete")
	}

	base := t.TempDir()
	clones := filepath.Join(base, "clones")
	old := time.Now().Add(-3 * time.Hour)
	mk := func(rel string, mtime time.Time) string {
		p := filepath.Join(clones, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "f"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		return p
	}
	oldJob := mk("0123456789abcdef", old)
	youngJob := mk("fedcba9876543210", time.Now())
	foreign := mk("my-documents", old)        // not a name this app makes
	shortHex := mk("0123456789abcde", old)    // wrong length
	upper := mk("ABCDEF0123456789", old)      // wrong case
	outside := filepath.Join(base, "outside") // a sibling of the clones folder
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(outside, old, old); err != nil {
		t.Fatal(err)
	}

	gitscan.CleanLeftovers(clones, time.Now())

	gone := func(p string) bool { _, err := os.Stat(p); return os.IsNotExist(err) }
	if !gone(oldJob) {
		t.Error("an old leftover clone was not removed")
	}
	for name, p := range map[string]string{"young": youngJob, "foreign": foreign, "short": shortHex, "upper": upper, "outside": outside} {
		if gone(p) {
			t.Errorf("%s folder was removed", name)
		}
	}
	gitscan.CleanLeftovers(filepath.Join(base, "does-not-exist"), time.Now()) // must not fail
}

// ---- a real git, against a local bare repository ----

func haveGit() bool { _, err := exec.LookPath("git"); return err == nil }

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// localRemote builds a bare repository with one commit on main and one on dev,
// and returns a Cloner that treats it as the "remote" of any link.
func localRemote(t *testing.T) (*gitscan.Cloner, string) {
	t.Helper()
	if !haveGit() {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	bare := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	for _, d := range []string{bare, work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	git(t, bare, "init", "--bare", "-b", "main")
	git(t, work, "init", "-b", "main")
	write := func(rel, body string) {
		p := filepath.Join(work, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("app/main.py", "import hashlib\n\ndef digest(b):\n    return hashlib.md5(b).hexdigest()\n")
	write("README.md", "hello\n")
	git(t, work, "add", "-A")
	git(t, work, "commit", "-m", "one")
	git(t, work, "push", bare, "main")
	git(t, work, "checkout", "-b", "dev")
	write("dev_only.py", "import hashlib\nhashlib.sha1(b'x')\n")
	git(t, work, "add", "-A")
	git(t, work, "commit", "-m", "two")
	git(t, work, "push", bare, "dev")

	clones := filepath.Join(t.TempDir(), "clones")
	url := "file:///" + strings.TrimPrefix(filepath.ToSlash(bare), "/")
	return &gitscan.Cloner{
		ClonesDir:         clones,
		RemoteURL:         func(gitscan.Repo) string { return url },
		AllowFileProtocol: true,
		Sources:           nil,
	}, clones
}

func TestRealCloneOfALocalRepository(t *testing.T) {
	c, clones := localRemote(t)
	cl, err := c.Fetch(context.Background(), "https://github.com/owner/proj", gitscan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rel, err := filepath.Rel(clones, cl.Dir); err != nil || strings.HasPrefix(rel, "..") {
		t.Fatalf("clone %q is not inside %q", cl.Dir, clones)
	}
	if _, err := os.Stat(filepath.Join(cl.Dir, "app", "main.py")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cl.Dir, "dev_only.py")); err == nil {
		t.Error("the default branch should not contain the dev file")
	}
	// no hooks were copied in from a template
	if ents, _ := os.ReadDir(filepath.Join(cl.Dir, ".git", "hooks")); len(ents) != 0 {
		t.Errorf("clone has %d hook files", len(ents))
	}
	if cl.Repo.Display() != "owner/proj" {
		t.Errorf("Display = %q", cl.Repo.Display())
	}
	if err := cl.Remove(); err != nil {
		t.Fatal(err)
	}
	if n := entries(t, clones); n != 0 {
		t.Errorf("%d entries left after Remove", n)
	}
}

func TestRealCloneOfABranchAndOfAMissingBranch(t *testing.T) {
	c, clones := localRemote(t)
	cl, err := c.Fetch(context.Background(), "https://github.com/owner/proj/tree/dev", gitscan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cl.Dir, "dev_only.py")); err != nil {
		t.Errorf("dev branch not cloned: %v", err)
	}
	_ = cl.Remove()

	_, err = c.Fetch(context.Background(), "https://github.com/owner/proj/tree/nope", gitscan.Options{})
	var ge *gitscan.Error
	if !errors.As(err, &ge) || ge.Kind != gitscan.KindNotFound || !strings.Contains(ge.Msg, "nope") {
		t.Fatalf("err = %v", err)
	}
	if n := entries(t, clones); n != 0 {
		t.Errorf("%d entries left", n)
	}
}

func TestFileProtocolIsRefusedByDefault(t *testing.T) {
	c, clones := localRemote(t)
	c.AllowFileProtocol = false // what the shipped app does
	_, err := c.Fetch(context.Background(), "https://github.com/owner/proj", gitscan.Options{})
	if err == nil {
		t.Fatal("a file remote was cloned although the file protocol is off")
	}
	if n := entries(t, clones); n != 0 {
		t.Errorf("%d entries left", n)
	}
}

func TestShippedClonerHasNoTestHooks(t *testing.T) {
	c := gitscan.New(t.TempDir())
	if c.RemoteURL != nil || c.AllowFileProtocol {
		t.Fatal("New must not enable the test-only settings")
	}
}

// One real public repository, only when asked for: ENCRYP_NET_TEST=1.
func TestRealPublicRepository(t *testing.T) {
	if os.Getenv("ENCRYP_NET_TEST") != "1" || !haveGit() {
		t.Skip("set ENCRYP_NET_TEST=1 to clone a public repository from github.com")
	}
	c := gitscan.New(filepath.Join(t.TempDir(), "clones"))
	c.Sources = nil // never look for a saved login
	cl, err := c.Fetch(context.Background(), "https://github.com/jpadilla/pyjwt", gitscan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Remove()
	if _, err := os.Stat(filepath.Join(cl.Dir, "jwt")); err != nil {
		t.Fatalf("jwt folder missing: %v", err)
	}
}

// A repository that does not exist looks, to anonymous git, like a private one:
// GitHub asks for a login in both cases. Only when asked for: ENCRYP_NET_TEST=1.
func TestRealMissingRepositoryAsksForALogin(t *testing.T) {
	if os.Getenv("ENCRYP_NET_TEST") != "1" || !haveGit() {
		t.Skip("set ENCRYP_NET_TEST=1 to contact github.com")
	}
	c := gitscan.New(filepath.Join(t.TempDir(), "clones"))
	c.Sources = nil
	_, err := c.Fetch(context.Background(), "https://github.com/jpadilla/this-repository-does-not-exist-0000", gitscan.Options{})
	var ge *gitscan.Error
	if !errors.As(err, &ge) || ge.Kind != gitscan.KindAuthRequired {
		t.Fatalf("err = %v", err)
	}
	t.Log(ge.Msg)
}
