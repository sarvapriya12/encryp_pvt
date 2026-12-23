package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// excludeFile lists what never goes to the public repository: one path per
// line (a trailing / means a whole folder), and `deny: word` lines for words
// that must not appear in any exported text file. The file itself is never exported.
const excludeFile = ".publish-exclude"

// rules is a parsed excludeFile.
type rules struct {
	paths []string
	deny  []string
}

func parseRules(raw string) rules {
	var r rules
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "deny:"):
			if w := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(l, "deny:"))); w != "" {
				r.deny = append(r.deny, w)
			}
		default:
			r.paths = append(r.paths, l)
		}
	}
	return r
}

// excluded says whether a slash path is left out of the public repository.
func (r rules) excluded(p string) bool {
	if p == excludeFile {
		return true
	}
	for _, x := range r.paths {
		if strings.HasSuffix(x, "/") && strings.HasPrefix(p, x) || p == x {
			return true
		}
	}
	return false
}

// export pushes the clean source, with the release tag, to the public repository.
// It only ever adds a commit on top of what is there (no force), so history is never rewritten.
func (a *app) export(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	version := fs.String("version", "", "release version; the commit must carry the tag v<version>")
	dry := fs.Bool("dry-run", false, "prepare and check the tree, push nothing")
	keep := fs.String("keep", "", "with -dry-run: copy the clean tree into this new folder")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version == "" {
		return errors.New("export needs -version")
	}
	a.runVersion, a.runDry = *version, *dry
	root, err := a.repoRoot()
	if err != nil {
		return err
	}
	if tag, _ := a.out(root, "git", "describe", "--exact-match", "--tags", "HEAD"); tag != "v"+*version && !*dry {
		return fmt.Errorf("HEAD is not tagged v%s (found %q)", *version, tag)
	}
	if !*dry {
		if err := a.requireOnMain(root); err != nil {
			return err
		}
	}
	if !*dry && a.cfg.PublicRepo == "" {
		return errors.New("PUBLIC_REPO_URL is not set")
	}
	raw, err := os.ReadFile(filepath.Join(root, excludeFile))
	if err != nil {
		return fmt.Errorf("%s: %w", excludeFile, err)
	}
	r := parseRules(string(raw))
	tree := filepath.Join(a.cfg.State, "export-tree")
	if err := os.RemoveAll(tree); err != nil {
		return err
	}
	if err := a.timed("Prepare the public source (committed files only, internal files left out)", func() error { return a.extract(root, tree, r) }); err != nil {
		return a.fail("Prepare the public source", err)
	}
	if err := a.timed("Check nothing private is in it (no keys, secrets files or internal notes)", func() error { return checkClean(tree, r) }); err != nil {
		return a.fail("Privacy check", err)
	}
	a.logf("clean tree ready: %s", tree)
	if *dry {
		if *keep != "" {
			return copyTree(tree, *keep)
		}
		return nil
	}
	if err := a.timed("Add the release to the public repository (one new commit and the tag, no force)", func() error { return a.push(tree, *version) }); err != nil {
		return a.fail("Push to the public repository", err)
	}
	a.notify(a.cfg.Hook, fmt.Sprintf("✅ **Source for v%s is on the public repository** (took %s)\nTag `v%s` was added on top of the existing history, nothing was rewritten.\nNothing private was included: no keys, secrets files or internal notes (checked before the push).\n%s\n%s",
		*version, fmtDuration(int(time.Since(a.started).Seconds())), *version, runURLLine(), stepsBlock(a.steps)))
	return nil
}

// extract writes the committed tree (git archive HEAD) into dst without the excluded paths.
func (a *app) extract(root, dst string, r rules) error {
	cmd := exec.CommandContext(a.ctx, "git", "archive", "--format=tar", "HEAD")
	cmd.Dir = root
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := untar(pipe, dst, r); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return err
	}
	io.Copy(io.Discard, pipe) // the archive's end padding: unread, git would wait for ever on a full pipe
	return cmd.Wait()
}

// untar unpacks regular files only, refusing any name that could leave dst.
func untar(src io.Reader, dst string, r rules) error {
	tr := tar.NewReader(src)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := path.Clean(h.Name)
		if h.Typeflag != tar.TypeReg || name == "." || strings.HasPrefix(name, "../") || path.IsAbs(name) || strings.Contains(name, ":") {
			continue // folders are made on demand; links and pax headers are skipped
		}
		if r.excluded(name) {
			continue
		}
		out := filepath.Join(dst, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, b, 0o644); err != nil {
			return err
		}
	}
}

// checkClean refuses a tree that still holds a key, a secrets file or a denied word.
func checkClean(tree string, r rules) error {
	return filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(tree, p)
		rel = filepath.ToSlash(rel)
		base := strings.ToLower(path.Base(rel))
		fixture := strings.Contains("/"+rel, "/testdata/") // the scanner's own test inputs hold fake secrets on purpose
		secret := strings.HasSuffix(base, ".pem") || base == ".env" || (strings.HasPrefix(base, ".env.") && base != ".env.example")
		if (secret && !fixture) || strings.Contains(rel, ".encryp-signing/") {
			return fmt.Errorf("%s looks like a key or a secrets file; it must not be published", rel)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.IndexByte(b, 0) >= 0 { // binary: names are checked, content is not
			return nil
		}
		low := strings.ToLower(string(b))
		for _, w := range r.deny {
			if strings.Contains(low, w) || strings.Contains(strings.ToLower(rel), w) {
				return fmt.Errorf("%s contains %q, which must not appear in the public repository", rel, w)
			}
		}
		return nil
	})
}

// push puts tree on top of the public repository's main branch and tags it.
func (a *app) push(tree, version string) error {
	repo := filepath.Join(a.cfg.State, "public-repo")
	var env []string
	if key := os.Getenv("PUBLIC_REPO_KEY"); key != "" {
		env = append(env, "GIT_SSH_COMMAND=ssh -i "+key+" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new")
	}
	name, email := os.Getenv("PUBLIC_GIT_NAME"), os.Getenv("PUBLIC_GIT_EMAIL")
	if name == "" || email == "" {
		return errors.New("PUBLIC_GIT_NAME and PUBLIC_GIT_EMAIL are not set (the author of the public commit)")
	}
	if err := os.RemoveAll(repo); err != nil {
		return err
	}
	if err := a.run("", env, "git", "clone", "--quiet", a.cfg.PublicRepo, repo); err != nil {
		return err
	}
	git := func(args ...string) error {
		return a.run(repo, env, "git", append([]string{"-c", "user.name=" + name, "-c", "user.email=" + email}, args...)...)
	}
	if err := git("checkout", "-B", "main"); err != nil {
		return err
	}
	// Empty the working tree (keeping .git), then lay the clean tree over it.
	entries, _ := os.ReadDir(repo)
	for _, e := range entries {
		if e.Name() != ".git" {
			if err := os.RemoveAll(filepath.Join(repo, e.Name())); err != nil {
				return err
			}
		}
	}
	if err := copyTree(tree, repo); err != nil {
		return err
	}
	if err := git("add", "-A"); err != nil {
		return err
	}
	if exec.Command("git", "-C", repo, "diff", "--cached", "--quiet").Run() == nil {
		a.logf("the public repository already has this exact source; nothing to commit")
	} else if err := git("commit", "--quiet", "-m", "Release v"+version); err != nil {
		return err
	}
	if err := git("tag", "v"+version); err != nil {
		return err
	}
	return git("push", "origin", "HEAD:refs/heads/main", "refs/tags/v"+version) // no force: a diverged history makes this fail
}

func runURLLine() string {
	if u := runURL(); u != "" {
		return "Run: " + u
	}
	return ""
}
