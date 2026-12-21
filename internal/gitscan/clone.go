package gitscan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Cloner checks and clones repositories into folders under ClonesDir.
type Cloner struct {
	// ClonesDir is the app-owned folder that holds one sub-folder per clone.
	ClonesDir string
	// Sources are tried, in order, when a repository needs a login and no
	// token was given. New fills in the user's git credentials and the GitHub CLI.
	Sources []CredentialSource

	// The two fields below exist so a test can use a local repository as the
	// "remote". The app never sets them, and they are not reachable from the
	// command line or from settings.
	RemoteURL         func(Repo) string
	AllowFileProtocol bool

	// GitPath overrides the lookup of the git program (tests).
	GitPath string
}

// New makes a Cloner that keeps its clones under clonesDir.
func New(clonesDir string) *Cloner {
	c := &Cloner{ClonesDir: clonesDir}
	if g, err := exec.LookPath("git"); err == nil {
		c.GitPath = g
		c.Sources = DefaultSources(g)
	}
	return c
}

// Options are the per-scan inputs of Fetch.
type Options struct {
	// Token is a personal access token the user pasted; empty means none.
	Token string
	// Progress, when set, is told the stage: "Checking link", "Cloning".
	Progress func(stage string)
}

// Clone is a repository cloned into a folder of its own.
type Clone struct {
	Repo Repo
	// Dir is the folder to scan.
	Dir string

	root   string // the folder that holds Dir and is removed as a whole
	clones string
}

// Fetch validates the link, checks that the repository can be reached (using
// a login when it needs one) and clones it. On any failure nothing is left on
// disk. On success the caller must call Remove when the scan is over.
func (c *Cloner) Fetch(ctx context.Context, link string, o Options) (*Clone, error) {
	repo, err := ParseURL(link)
	if err != nil {
		return nil, &Error{Kind: KindInvalid, Msg: strings.TrimPrefix(err.Error(), ErrBadLink.Error()+": "), Err: err}
	}
	git, gerr := c.git()
	if gerr != nil {
		return nil, gerr
	}
	progress := o.Progress
	if progress == nil {
		progress = func(string) {}
	}
	progress("Checking link")
	auth, err := c.authorize(ctx, git, repo, o, progress)
	if err != nil {
		return nil, err
	}
	progress("Cloning")
	return c.clone(ctx, git, repo, auth)
}

func (c *Cloner) git() (string, error) {
	if c.GitPath != "" {
		return c.GitPath, nil
	}
	g, err := exec.LookPath("git")
	if err != nil {
		return "", &Error{Kind: KindNoGit, Msg: gitMissingMsg, Err: err}
	}
	return g, nil
}

var gitVersionRe = regexp.MustCompile(`(\d+)\.(\d+)`)

// needGitForToken refuses a token when git is too old to take it from the environment.
func needGitForToken(ctx context.Context, git string) error {
	out, err := runGit(ctx, git, "", baseEnv(false), "", []string{"--version"})
	if err != nil {
		return nil // the real command will report the problem
	}
	m := gitVersionRe.FindStringSubmatch(out.Stdout)
	if m == nil {
		return nil
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < minGitMajor || (major == minGitMajor && minor < minGitMinor) {
		return &Error{Kind: KindFailed, Msg: fmt.Sprintf("Git %d.%d or newer is needed to use a token; update git from git-scm.com", minGitMajor, minGitMinor)}
	}
	return nil
}

// authorize finds out how to reach the repository: anonymously, with the
// pasted token, or with a login the user already has. It returns nil Auth for
// a public repository.
func (c *Cloner) authorize(ctx context.Context, git string, repo Repo, o Options, progress func(string)) (*Auth, error) {
	first := c.check(ctx, git, repo, nil)
	if first == nil {
		return nil, nil
	}
	var fe *Error
	if !errors.As(first, &fe) || fe.Kind != KindAuthRequired {
		return nil, first
	}
	if o.Token != "" {
		if !ValidToken(o.Token) {
			return nil, &Error{Kind: KindAuthRejected, Msg: "That does not look like a GitHub token. Paste it again, without spaces."}
		}
		if err := needGitForToken(ctx, git); err != nil {
			return nil, err
		}
		a := TokenAuth(o.Token)
		if err := c.check(ctx, git, repo, &a); err != nil {
			return nil, err
		}
		return &a, nil
	}
	for _, s := range c.Sources {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		a, ok := s.Get(ctx)
		if !ok {
			continue
		}
		if needGitForToken(ctx, git) != nil {
			return nil, first
		}
		progress("Checking link (using " + s.Name + ")")
		if c.check(ctx, git, repo, &a) == nil {
			return &a, nil
		}
	}
	return nil, first
}

// transportFlags limit git to https (and, only in tests, one local path form),
// turn off credential helpers and keep any hook or filter from running.
func (c *Cloner) transportFlags() []string {
	file := "never"
	if c.AllowFileProtocol {
		file = "always"
	}
	return []string{
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "protocol.file.allow=" + file,
		"-c", "protocol.ext.allow=never",
		"-c", "credential.helper=",
		"-c", "core.fsmonitor=false",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
		"-c", "filter.lfs.required=false",
	}
}

func (c *Cloner) remote(repo Repo) string {
	if c.RemoteURL != nil {
		return c.RemoteURL(repo)
	}
	return repo.CloneURL()
}

// CheckArgs is the git command line that asks whether the repository exists.
func (c *Cloner) CheckArgs(repo Repo) []string {
	args := append(c.transportFlags(), "ls-remote", "--quiet")
	if repo.Branch != "" {
		args = append(args, "--exit-code", "--heads", "--", c.remote(repo), "refs/heads/"+repo.Branch)
	} else {
		args = append(args, "--", c.remote(repo), "HEAD")
	}
	return args
}

// check asks git, without ever prompting, whether the repository can be read.
func (c *Cloner) check(ctx context.Context, git string, repo Repo, auth *Auth) error {
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	out, err := runGit(cctx, git, "", append(baseEnv(false), auth.env()...), "", c.CheckArgs(repo))
	if err == nil && out.Code == 0 {
		return nil
	}
	return c.explain(ctx, cctx, repo, auth, out, err)
}

// explain turns a failed git run into an Error with a plain message.
func (c *Cloner) explain(parent, run context.Context, repo Repo, auth *Auth, out gitOut, err error) error {
	if parent.Err() != nil {
		return parent.Err()
	}
	if run.Err() != nil {
		return &Error{Kind: KindTimeout, Msg: "GitHub did not answer in time. Check your connection and try again."}
	}
	if err != nil {
		return &Error{Kind: KindFailed, Msg: "Git could not be run: " + err.Error(), Err: err}
	}
	low := strings.ToLower(out.Stderr)
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(low, s) {
				return true
			}
		}
		return false
	}
	switch {
	case out.Code == 2 && repo.Branch != "" && strings.TrimSpace(out.Stderr) == "":
		return &Error{Kind: KindNotFound, Msg: "The repository exists but has no branch named " + repo.Branch + "."}
	case has("terminal prompts disabled", "could not read username", "could not read password",
		"authentication failed", "invalid username or password", "access denied", "error: 401", "error: 403"):
		if auth == nil {
			return &Error{Kind: KindAuthRequired, Msg: repo.Display() + " is private, or the link is wrong. If you have access to it, sign in with a token."}
		}
		return &Error{Kind: KindAuthRejected, Msg: "GitHub did not accept that login for " + repo.Display() + ". The token may be wrong, expired or without access to this repository."}
	case has("repository not found", "error: 404"):
		if auth == nil {
			return &Error{Kind: KindNotFound, Msg: "Repository " + repo.Display() + " was not found. Check the link."}
		}
		return &Error{Kind: KindAuthRejected, Msg: repo.Display() + " was not found with that login. The link may be wrong, or the account has no access to it."}
	case has("could not resolve host", "failed to connect", "timed out", "network is unreachable", "unable to access", "handshake", "connection"):
		return &Error{Kind: KindNetwork, Msg: "GitHub could not be reached. Check your internet connection and try again."}
	}
	return &Error{Kind: KindFailed, Msg: "Git reported: " + auth.redact(lastLine(out.Stderr))}
}

// job is the folder of one clone.
type job struct {
	root, src, template, hooks string
}

var jobNameRe = regexp.MustCompile(`^[0-9a-f]{` + strconv.Itoa(cloneFolderLen) + `}$`)

func (c *Cloner) newJob() (*job, error) {
	if c.ClonesDir == "" {
		return nil, &Error{Kind: KindFailed, Msg: "There is no folder to keep the temporary copy in."}
	}
	if err := os.MkdirAll(c.ClonesDir, 0o700); err != nil {
		return nil, &Error{Kind: KindFailed, Msg: "Cannot create the folder for the temporary copy: " + err.Error(), Err: err}
	}
	b := make([]byte, jobNameBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, &Error{Kind: KindFailed, Msg: "Cannot make a temporary folder name: " + err.Error(), Err: err}
	}
	root := filepath.Join(c.ClonesDir, hex.EncodeToString(b))
	j := &job{root: root, src: filepath.Join(root, "src"), template: filepath.Join(root, "template"), hooks: filepath.Join(root, "nohooks")}
	if err := os.Mkdir(root, 0o700); err != nil {
		return nil, &Error{Kind: KindFailed, Msg: "Cannot create the folder for the temporary copy: " + err.Error(), Err: err}
	}
	if err := os.Mkdir(j.template, 0o700); err != nil {
		removeJob(c.ClonesDir, root)
		return nil, &Error{Kind: KindFailed, Msg: "Cannot create the folder for the temporary copy: " + err.Error(), Err: err}
	}
	return j, nil
}

// cloneArgs is the git command line that clones the repository into the job's folder.
func (c *Cloner) cloneArgs(repo Repo, j *job) []string {
	args := append(c.transportFlags(),
		"-c", "core.hooksPath="+filepath.ToSlash(j.hooks),
		"-c", "core.symlinks=false",
		"-c", "core.longpaths=true",
		"clone", "--depth", "1", "--no-tags", "--single-branch", "--no-recurse-submodules",
		"--template="+filepath.ToSlash(j.template),
	)
	if repo.Branch != "" {
		args = append(args, "--branch="+repo.Branch)
	}
	return append(args, "--", c.remote(repo), j.src)
}

// CloneArgsFor builds the clone command line for repo with placeholder folders.
// It exists so tests can check the hardening flags without cloning anything.
func (c *Cloner) CloneArgsFor(repo Repo, folder string) []string {
	return c.cloneArgs(repo, &job{root: folder, src: filepath.Join(folder, "src"), template: filepath.Join(folder, "template"), hooks: filepath.Join(folder, "nohooks")})
}

// CloneEnv is the environment of the clone process for the given login (nil for none).
func CloneEnv(a *Auth) []string { return append(baseEnv(false), a.env()...) }

func (c *Cloner) clone(ctx context.Context, git string, repo Repo, auth *Auth) (*Clone, error) {
	j, err := c.newJob()
	if err != nil {
		return nil, err
	}
	fail := func(e error) (*Clone, error) {
		removeJob(c.ClonesDir, j.root)
		return nil, e
	}
	rctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	tctx, stop := context.WithTimeout(rctx, cloneTimeout)
	defer stop()
	go watchSize(tctx, j.root, cancel)

	out, err := runGit(tctx, git, c.ClonesDir, append(baseEnv(false), auth.env()...), "", c.cloneArgs(repo, j))
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	if errors.Is(context.Cause(tctx), errTooLarge) {
		return fail(&Error{Kind: KindTooLarge, Msg: fmt.Sprintf("%s is larger than %d MB, which is more than Encrypp will download for a scan.", repo.Display(), maxCloneBytes>>20)})
	}
	if err != nil || out.Code != 0 {
		return fail(c.explain(ctx, tctx, repo, auth, out, err))
	}
	if st, e := os.Stat(j.src); e != nil || !st.IsDir() {
		return fail(&Error{Kind: KindFailed, Msg: "Git finished but the copy is missing."})
	}
	return &Clone{Repo: repo, Dir: j.src, root: j.root, clones: c.ClonesDir}, nil
}

var errTooLarge = errors.New("clone too large")

// watchSize stops the clone when its folder grows past the limit.
func watchSize(ctx context.Context, dir string, cancel context.CancelCauseFunc) {
	for {
		sleepCtx(ctx, sizePollEvery)
		if ctx.Err() != nil {
			return
		}
		var total int64
		_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if info, e := d.Info(); e == nil {
				total += info.Size()
			}
			return nil
		})
		if total > maxCloneBytes {
			cancel(errTooLarge)
			return
		}
	}
}

// Remove deletes the clone's folder. It refuses to delete anything that is
// not a folder made by this package directly under the clones folder.
func (cl *Clone) Remove() error {
	if cl == nil {
		return nil
	}
	return removeJob(cl.clones, cl.root)
}

// removeJob deletes root only when it is a direct child of clones whose name
// is one this package makes, and is a real folder (not a link).
func removeJob(clones, root string) error {
	if clones == "" || root == "" {
		return errors.New("refusing to delete: no folder given")
	}
	absClones, err1 := filepath.Abs(clones)
	absRoot, err2 := filepath.Abs(root)
	if err1 != nil || err2 != nil {
		return errors.New("refusing to delete: cannot resolve the folder")
	}
	if filepath.Dir(absRoot) != filepath.Clean(absClones) || !jobNameRe.MatchString(filepath.Base(absRoot)) {
		return errors.New("refusing to delete a folder that is not a clone of this app")
	}
	st, err := os.Lstat(absRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 {
		return errors.New("refusing to delete: not a plain folder")
	}
	var last error
	for i := 0; i < removeTries; i++ {
		if last = os.RemoveAll(absRoot); last == nil {
			return nil
		}
		sleepCtx(context.Background(), removeWait)
	}
	return last
}
