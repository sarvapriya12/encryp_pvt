package core_test

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"encrypinv/internal/core/walk"
)

// The pure-Go matcher is compared with `git check-ignore` as an oracle. These
// tests need git; without it they skip with a message (the matcher itself is
// fully covered by walk_ignore_test.go without git).

func walkGit(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("git")
	if err != nil {
		t.Skipf("git is not installed (%v): oracle comparison skipped; the pure-Go matcher is still tested by the table tests", err)
	}
	return p
}

func walkRunGit(t *testing.T, gitPath, dir string, stdin []byte, args ...string) ([]byte, int) {
	t.Helper()
	cfg := filepath.Join(dir, ".nonexistent-global-config")
	full := append([]string{"-C", dir, "-c", "core.excludesFile=" + filepath.Join(dir, ".no-global-excludes"), "-c", "core.autocrlf=false"}, args...)
	cmd := exec.Command(gitPath, full...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+cfg, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	var out, errb bytes.Buffer
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("git %v: %v", args, err)
		}
		code = ee.ExitCode()
	}
	if code > 1 {
		t.Fatalf("git %v exited %d: %s", args, code, errb.String())
	}
	return out.Bytes(), code
}

// walkTree is a set of files (with content) on disk plus the directories that
// hold them.
type walkTree struct {
	files map[string]string // repo-relative slash path -> content
}

func (tr *walkTree) dirs() map[string]bool {
	d := map[string]bool{}
	for p := range tr.files {
		for i := 0; i < len(p); i++ {
			if p[i] == '/' {
				d[p[:i]] = true
			}
		}
	}
	return d
}

func (tr *walkTree) write(t *testing.T, root string) {
	t.Helper()
	for p, c := range tr.files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// matcherFor builds the Matcher the walker would use: .git/info/exclude first,
// then every .gitignore from shallow to deep.
func (tr *walkTree) matcherFor() *walk.Matcher {
	m := walk.NewMatcher()
	if c, ok := tr.files[".git/info/exclude"]; ok {
		m.Add("", []byte(c))
	}
	var names []string
	for p := range tr.files {
		if p == ".gitignore" || strings.HasSuffix(p, "/.gitignore") {
			names = append(names, p)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		di, dj := strings.Count(names[i], "/"), strings.Count(names[j], "/")
		if di != dj {
			return di < dj
		}
		return names[i] < names[j]
	})
	for _, p := range names {
		base := strings.TrimSuffix(strings.TrimSuffix(p, ".gitignore"), "/")
		m.Add(base, []byte(tr.files[p]))
	}
	return m
}

// compare runs git check-ignore on every path of the tree and reports each
// disagreement with the Matcher.
func (tr *walkTree) compare(t *testing.T, gitPath string) []string {
	t.Helper()
	root := t.TempDir()
	// .git/info/exclude is created by git init; write it after init.
	exclude, hasExclude := tr.files[".git/info/exclude"]
	delete(tr.files, ".git/info/exclude")
	tr.write(t, root)
	walkRunGit(t, gitPath, root, nil, "init", "-q")
	walkRunGit(t, gitPath, root, nil, "config", "core.ignorecase", "false")
	if hasExclude {
		if err := os.MkdirAll(filepath.Join(root, ".git", "info"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, ".git", "info", "exclude"), []byte(exclude), 0o644); err != nil {
			t.Fatal(err)
		}
		tr.files[".git/info/exclude"] = exclude
	}
	dirs := tr.dirs()
	var paths []string
	for p := range tr.files {
		if !strings.HasPrefix(p, ".git/") {
			paths = append(paths, p)
		}
	}
	for d := range dirs {
		if d != ".git" && !strings.HasPrefix(d, ".git/") {
			paths = append(paths, d)
		}
	}
	sort.Strings(paths)
	var stdin bytes.Buffer
	for _, p := range paths {
		stdin.WriteString(p)
		stdin.WriteByte(0)
	}
	out, _ := walkRunGit(t, gitPath, root, stdin.Bytes(), "check-ignore", "--no-index", "-z", "--stdin")
	gitIgnored := map[string]bool{}
	for _, p := range bytes.Split(out, []byte{0}) {
		if len(p) > 0 {
			gitIgnored[string(p)] = true
		}
	}
	t.Logf("%d paths compared, %d ignored by git", len(paths), len(gitIgnored))
	m := tr.matcherFor()
	var diffs []string
	for _, p := range paths {
		got := m.Ignored(p, dirs[p])
		if got != gitIgnored[p] {
			diffs = append(diffs, fmt.Sprintf("%s (dir=%v): matcher=%v git=%v", p, dirs[p], got, gitIgnored[p]))
		}
	}
	return diffs
}

// walkNameOK says whether a path can exist on every OS the tests run on.
func walkNameOK(p string) bool {
	if !walkASCIIPrintable(p) || strings.ContainsAny(p, "*?<>:\"|\\") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return false
		}
	}
	return true
}

func walkASCIIPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// TestWalkIgnoreTableAgainstGit runs every table case through git, so the
// expected values in the table are checked against the real thing.
func TestWalkIgnoreTableAgainstGit(t *testing.T) {
	gitPath := walkGit(t)
	for _, c := range walkIgnoreCases() {
		if !walkNameOK(c.path) {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			tr := &walkTree{files: map[string]string{}}
			giPath := ".gitignore"
			if c.base != "" {
				giPath = c.base + "/.gitignore"
			}
			tr.files[giPath] = c.patterns
			if c.isDir {
				tr.files[c.path+"/.keep"] = ""
			} else {
				tr.files[c.path] = "x"
			}
			if diffs := tr.compare(t, gitPath); len(diffs) > 0 {
				t.Fatalf("patterns %q: %s", c.patterns, strings.Join(diffs, "; "))
			}
		})
	}
}

var (
	walkOracleNames = []string{"a", "b", "ab", "abc", "x.log", "y.log", "keep.log", "build", "src", "docs", "t.tmp", "A.log", "d1", "d2", "f1.txt", "f2.txt", "main.go", "main_test.go"}
	walkOraclePats  = []string{
		"a", "b", "ab", "abc", "*.log", "!keep.log", "build/", "/build", "build/*", "!build/keep.txt", "src/", "/src/*", "!/src/main.go",
		"docs/**", "**/docs", "**/d1/f1.txt", "d1/**/f2.txt", "a/**/b", "*", "!*.go", "/*", "!/src", "*.t[a-m]p", "[ab]", "[!a]b", "?", "??", "a?c",
		"f[0-9].txt", "f*.txt", "**/*.tmp", "main*", "*_test.go", "!main_test.go", "d?/", "d*/f1.txt", "/d1/", "x.log/", "**", "src/**/main.go",
		"[[:digit:]]*", "*[[:upper:]]*", "\\!x", "\\#y", "# comment", "", "  ", "a ", "/a/b", "a/b/", "**/b/", "!**/keep.log", "ab*", "*b",
	}
)

func walkRandomTree(r *rand.Rand) *walkTree {
	tr := &walkTree{files: map[string]string{}}
	n := 25 + r.Intn(35)
	for i := 0; i < n; i++ {
		depth := 1 + r.Intn(3)
		segs := make([]string, depth)
		for j := range segs {
			segs[j] = walkOracleNames[r.Intn(len(walkOracleNames))]
		}
		tr.files[strings.Join(segs, "/")] = "x"
	}
	// A path cannot be both a file and a directory: drop files that are prefixes
	// of other paths.
	for p := range tr.files {
		for q := range tr.files {
			if strings.HasPrefix(q, p+"/") {
				delete(tr.files, p)
				break
			}
		}
	}
	randPats := func(max int) string {
		var b strings.Builder
		for i, k := 0, 1+r.Intn(max); i < k; i++ {
			b.WriteString(walkOraclePats[r.Intn(len(walkOraclePats))])
			b.WriteString("\n")
		}
		return b.String()
	}
	tr.files[".gitignore"] = randPats(7)
	dirs := tr.dirs()
	var dl []string
	for d := range dirs {
		dl = append(dl, d)
	}
	sort.Strings(dl)
	for i, k := 0, r.Intn(4); i < k && len(dl) > 0; i++ {
		d := dl[r.Intn(len(dl))]
		tr.files[d+"/.gitignore"] = randPats(4)
	}
	if r.Intn(3) == 0 {
		tr.files[".git/info/exclude"] = randPats(2)
	}
	return tr
}

// TestWalkIgnoreRandomTreesAgainstGit compares the matcher with git on random
// trees with nested .gitignore files and .git/info/exclude.
func TestWalkIgnoreRandomTreesAgainstGit(t *testing.T) {
	gitPath := walkGit(t)
	trees := 60
	if testing.Short() {
		trees = 10
	}
	for seed := int64(1); seed <= int64(trees); seed++ {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			t.Parallel()
			tr := walkRandomTree(rand.New(rand.NewSource(seed)))
			// Keep a record of the setup so a failure can be reproduced.
			if diffs := tr.compare(t, gitPath); len(diffs) > 0 {
				var setup strings.Builder
				var names []string
				for p := range tr.files {
					if strings.HasSuffix(p, ".gitignore") || strings.HasSuffix(p, "info/exclude") {
						names = append(names, p)
					}
				}
				sort.Strings(names)
				for _, p := range names {
					fmt.Fprintf(&setup, "  %s: %q\n", p, tr.files[p])
				}
				t.Fatalf("%d disagreements with git:\n  %s\nignore files:\n%s", len(diffs), strings.Join(diffs, "\n  "), setup.String())
			}
		})
	}
}
