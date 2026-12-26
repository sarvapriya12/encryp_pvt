package walk

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"encrypinv/internal/utils"
)

const (
	gitIgnoreName = ".gitignore"
	encIgnoreName = ".encrypinvignore"
	// maxIgnoreFile caps how much of an ignore file is read.
	maxIgnoreFile = 1 << 20
)

// discoverer finds candidate files. It runs in one goroutine, so the order in
// which it visits things (sorted by name) is deterministic.
type discoverer struct {
	root     string // absolute, symlink-free root
	opts     Options
	warnings []string
	missing  int
	visited  map[string]bool // real directories walked (only with FollowSymlinks)
	kept     []string        // ignored files Options.KeepIgnored selected
}

func (d *discoverer) warn(format string, a ...any) {
	d.warnings = append(d.warnings, fmt.Sprintf(format, a...))
}

// errText returns the reason inside an error without the path os puts in it,
// so warnings never carry absolute paths.
func errText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func dirLabel(rel string) string {
	if rel == "" {
		return "."
	}
	return rel
}

// readIgnoreFile reads an ignore file if it is a regular file (not a symlink)
// within the size cap.
func readIgnoreFile(path string) []byte {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	data, tooLarge, err := utils.ReadCapped(path, maxIgnoreFile)
	if err != nil || tooLarge {
		return nil
	}
	return data
}

// viaWalk lists files with the built-in matcher.
func (d *discoverer) viaWalk(ctx context.Context) ([]candidate, error) {
	var gi, ei *Matcher
	if !d.opts.NoIgnore {
		gi, ei = NewMatcher(), NewMatcher()
		if data := readIgnoreFile(filepath.Join(d.root, ".git", "info", "exclude")); data != nil {
			gi.Add("", data)
		}
	}
	if d.opts.FollowSymlinks {
		d.visited = map[string]bool{}
	}
	var out []candidate
	err := d.walkDir(ctx, d.root, "", d.root, 0, gi, ei, &out)
	return out, err
}

// walkDir lists absDir (repo-relative path relDir, real path realDir). gi and
// ei are nil when ignoring is off for this walk.
func (d *discoverer) walkDir(ctx context.Context, absDir, relDir, realDir string, depth int, gi, ei *Matcher, out *[]candidate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxDepth {
		d.warn("directory %s is nested deeper than %d levels and was not entered", dirLabel(relDir), maxDepth)
		return nil
	}
	if d.visited != nil {
		d.visited[realDir] = true
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		d.warn("cannot read directory %s: %s", dirLabel(relDir), errText(err))
		return nil
	}
	if gi != nil {
		defer gi.reset(gi.mark())
		if data := readIgnoreFile(filepath.Join(absDir, gitIgnoreName)); data != nil {
			gi.Add(relDir, data)
		}
	}
	if ei != nil {
		defer ei.reset(ei.mark())
		if data := readIgnoreFile(filepath.Join(absDir, encIgnoreName)); data != nil {
			ei.Add(relDir, data)
		}
	}
	ignored := func(rel string, isDir bool) bool {
		return (gi != nil && gi.matchSelf(rel, isDir)) || (ei != nil && ei.matchSelf(rel, isDir))
	}
	for _, e := range entries {
		name := e.Name()
		if name == ".git" {
			continue
		}
		rel := name
		if relDir != "" {
			rel = relDir + "/" + name
		}
		abs := filepath.Join(absDir, name)
		mode := e.Type()
		switch {
		case mode&fs.ModeSymlink != 0:
			if err := d.link(ctx, abs, rel, depth, gi, ei, ignored, out); err != nil {
				return err
			}
		case mode.IsDir():
			if ignored(rel, true) {
				continue
			}
			if err := d.walkDir(ctx, abs, rel, filepath.Join(realDir, name), depth+1, gi, ei, out); err != nil {
				return err
			}
		case mode.IsRegular():
			if ignored(rel, false) {
				byGitignore := ei == nil || !ei.matchSelf(rel, false)
				if byGitignore && d.opts.KeepIgnored != nil && d.opts.KeepIgnored(rel) {
					d.kept = append(d.kept, rel)
				}
				continue
			}
			c := candidate{rel: rel, abs: abs}
			if info, err := e.Info(); err == nil {
				c.size = info.Size()
			}
			*out = append(*out, c)
		default:
			if ignored(rel, false) {
				continue
			}
			*out = append(*out, candidate{rel: rel, abs: abs, skip: SkipIrregular})
		}
	}
	return nil
}

// link handles a symlink entry: skipped by default, followed only inside the root.
func (d *discoverer) link(ctx context.Context, abs, rel string, depth int, gi, ei *Matcher, ignored func(string, bool) bool, out *[]candidate) error {
	if !d.opts.FollowSymlinks {
		// git treats a symlink as a file, so "dir/" rules do not match it.
		if !ignored(rel, false) {
			*out = append(*out, candidate{rel: rel, abs: abs, skip: SkipSymlink})
		}
		return nil
	}
	target, err := filepath.EvalSymlinks(abs)
	if err != nil {
		if !ignored(rel, false) {
			*out = append(*out, candidate{rel: rel, abs: abs, skip: SkipUnreadable})
		}
		return nil
	}
	if _, err := relOf(d.root, target); err != nil && target != d.root {
		if !ignored(rel, false) {
			*out = append(*out, candidate{rel: rel, abs: abs, skip: SkipEscape})
		}
		return nil
	}
	st, err := os.Stat(target)
	if err != nil {
		if !ignored(rel, false) {
			*out = append(*out, candidate{rel: rel, abs: abs, skip: SkipUnreadable})
		}
		return nil
	}
	if st.IsDir() {
		if ignored(rel, true) {
			return nil
		}
		if d.visited[target] {
			*out = append(*out, candidate{rel: rel, abs: abs, skip: SkipLoop})
			return nil
		}
		return d.walkDir(ctx, abs, rel, target, depth+1, gi, ei, out)
	}
	if ignored(rel, false) {
		return nil
	}
	c := candidate{rel: rel, abs: abs, size: st.Size()}
	if !st.Mode().IsRegular() {
		c.skip = SkipIrregular
	}
	*out = append(*out, c)
	return nil
}

// viaGit lists files with `git ls-files`. ok is false when git cannot be used
// (not installed, root is not the top of a work tree, or git failed); the
// caller then falls back to viaWalk. err is only a context error.
func (d *discoverer) viaGit(ctx context.Context) (cands []candidate, ok bool, err error) {
	bin := d.opts.GitBinary
	if bin == "" {
		bin = "git"
	}
	gitPath, lerr := exec.LookPath(bin)
	if lerr != nil {
		return nil, false, nil
	}
	// fsmonitor and hooks are code a scanned repo's config could name; switch
	// off the one that applies to read-only plumbing commands.
	base := []string{"-C", d.root, "-c", "core.fsmonitor=false"}

	top, rerr := runGit(ctx, gitPath, append(base, "rev-parse", "--show-toplevel"))
	if rerr != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, nil
	}
	topInfo, terr := os.Stat(strings.TrimSpace(string(top)))
	rootInfo, rterr := os.Stat(d.root)
	if terr != nil || rterr != nil || !os.SameFile(topInfo, rootInfo) {
		// A subdirectory of a repository: git would not list a directory the
		// parent's rules ignore, so use the built-in matcher.
		return nil, false, nil
	}

	out, lserr := runGit(ctx, gitPath, append(base, "ls-files", "-z", "--cached", "--others", "--exclude-standard"))
	if lserr != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		d.warn("git ls-files failed (%s); used the built-in ignore matcher", errText(lserr))
		return nil, false, nil
	}

	if d.opts.FollowSymlinks {
		d.visited = map[string]bool{d.root: true}
	}
	var dirs []string // directories git reported as entries (nested repositories)
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		p := string(raw)
		isDirEntry := strings.HasSuffix(p, "/")
		p = strings.TrimSuffix(p, "/")
		if p == "" || !filepath.IsLocal(filepath.FromSlash(p)) || strings.Contains(p, "//") {
			d.warn("ignored unsafe path reported by git: %q", p)
			continue
		}
		abs := filepath.Join(d.root, filepath.FromSlash(p))
		if isDirEntry {
			dirs = append(dirs, p)
			continue
		}
		info, serr := os.Lstat(abs)
		switch {
		case errors.Is(serr, fs.ErrNotExist):
			d.missing++
		case serr != nil:
			cands = append(cands, candidate{rel: p, abs: abs, skip: SkipUnreadable})
		case info.IsDir():
			dirs = append(dirs, p) // a submodule
		case info.Mode()&fs.ModeSymlink != 0:
			ign := func(string, bool) bool { return false }
			if err := d.link(ctx, abs, p, 0, NewMatcher(), nil, ign, &cands); err != nil {
				return nil, false, err
			}
		case info.Mode().IsRegular():
			cands = append(cands, candidate{rel: p, abs: abs, size: info.Size()})
		default:
			cands = append(cands, candidate{rel: p, abs: abs, skip: SkipIrregular})
		}
	}
	// Nested repositories and submodules are part of the tree: list their files
	// with the built-in matcher, which reads their own ignore files.
	sort.Strings(dirs)
	for _, p := range dirs {
		abs := filepath.Join(d.root, filepath.FromSlash(p))
		gi := NewMatcher()
		if data := readIgnoreFile(filepath.Join(abs, ".git", "info", "exclude")); data != nil {
			gi.Add(p, data)
		}
		if err := d.walkDir(ctx, abs, p, filepath.Join(d.root, filepath.FromSlash(p)), 1, gi, nil, &cands); err != nil {
			return nil, false, err
		}
	}
	return d.applyEncrypinvignore(cands), true, nil
}

// applyEncrypinvignore removes files matched by .encrypinvignore files. In git
// mode these files are read from the directories that hold listed files.
func (d *discoverer) applyEncrypinvignore(cands []candidate) []candidate {
	dirSet := map[string]bool{"": true}
	for _, c := range cands {
		for i := 0; i < len(c.rel); i++ {
			if c.rel[i] == '/' {
				dirSet[c.rel[:i]] = true
			}
		}
	}
	dirs := make([]string, 0, len(dirSet))
	for dir := range dirSet {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs) // a directory sorts before everything below it
	ei := NewMatcher()
	for _, dir := range dirs {
		if data := readIgnoreFile(filepath.Join(d.root, filepath.FromSlash(dir), encIgnoreName)); data != nil {
			ei.Add(dir, data)
		}
	}
	if ei.Len() == 0 {
		return cands
	}
	out := cands[:0]
	for _, c := range cands {
		if !ei.Ignored(c.rel, false) {
			out = append(out, c)
		}
	}
	return out
}

func runGit(ctx context.Context, gitPath string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, gitPath, args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return stdout.Bytes(), nil
}
