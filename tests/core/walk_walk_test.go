package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/core/walk"
)

// walkMk writes files (path -> content) under a new temp dir and returns it.
func walkMk(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, c := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func walkMust(t *testing.T, root string, opts walk.Options) *walk.Result {
	t.Helper()
	res, err := walk.Walk(context.Background(), root, opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func walkPaths(res *walk.Result) []string {
	out := []string{}
	for _, f := range res.Files {
		out = append(out, f.RelPath)
	}
	return out
}

func walkByPath(res *walk.Result) map[string]walk.File {
	m := map[string]walk.File{}
	for _, f := range res.Files {
		m[f.RelPath] = f
	}
	return m
}

func TestWalkBasicClassificationAndOrder(t *testing.T) {
	t.Parallel()
	root := walkMk(t, map[string]string{
		"b.py":                    "import hashlib\n",
		"a/z.go":                  "package a\n",
		"a/A.go":                  "package a\n",
		"vendor/lib/x.c":          "int x;\n",
		"src/test/java/T.java":    "class T {}\n",
		"pom.xml":                 "<project/>",
		"keys/k.pem":              "-----BEGIN PUBLIC KEY-----\n",
		"README.md":               "# hi\n",
		".github/workflows/a.yml": "on: push\n",
	})
	res := walkMust(t, root, walk.Options{Git: walk.GitOff})
	want := []string{".github/workflows/a.yml", "README.md", "a/A.go", "a/z.go", "b.py", "keys/k.pem", "pom.xml", "src/test/java/T.java", "vendor/lib/x.c"}
	if got := walkPaths(res); !reflect.DeepEqual(got, want) {
		t.Fatalf("paths:\n got %v\nwant %v", got, want)
	}
	by := walkByPath(res)
	check := func(p, lang, kind, ctx string) {
		t.Helper()
		f := by[p]
		if f.Lang != lang || f.Kind != kind || f.Context != ctx || f.SkipReason != "" {
			t.Errorf("%s = %+v, want %s/%s/%s", p, f, lang, kind, ctx)
		}
	}
	check("b.py", "python", "source", "normal")
	check("vendor/lib/x.c", "c", "source", "vendored")
	check("src/test/java/T.java", "java", "source", "test")
	check("pom.xml", "xml", "manifest", "normal")
	check("keys/k.pem", "pem", "key", "normal")
	check("README.md", "markdown", "doc", "normal")
	if by["a/z.go"].Size != int64(len("package a\n")) {
		t.Errorf("size = %d", by["a/z.go"].Size)
	}
	if res.Stats.Files != len(want) || res.Stats.Source != "walk" {
		t.Errorf("stats = %+v", res.Stats)
	}
	for _, f := range res.Files {
		if strings.Contains(f.RelPath, "\\") || filepath.IsAbs(f.RelPath) || strings.HasPrefix(f.RelPath, "../") {
			t.Errorf("bad path %q", f.RelPath)
		}
	}
}

func TestWalkSkipsGitDirectoryAndFile(t *testing.T) {
	t.Parallel()
	root := walkMk(t, map[string]string{
		".git/config":     "[core]\n",
		".git/HEAD":       "ref: refs/heads/main\n",
		"sub/.git":        "gitdir: ../.git/modules/sub\n", // a submodule marker file
		"sub/code.go":     "package sub\n",
		"keep/.gitignore": "x\n",
	})
	res := walkMust(t, root, walk.Options{Git: walk.GitOff})
	want := []string{"keep/.gitignore", "sub/code.go"}
	if got := walkPaths(res); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// NoIgnore still skips .git
	res = walkMust(t, root, walk.Options{NoIgnore: true})
	if got := walkPaths(res); !reflect.DeepEqual(got, want) {
		t.Fatalf("NoIgnore: got %v want %v", got, want)
	}
}

func TestWalkSkipReasons(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("a", 3000)
	root := walkMk(t, map[string]string{
		"ok.txt":    "hello",
		"bin.dat":   "abc\x00def",
		"big.js":    big,
		"empty.pem": "",
		"late.bin":  strings.Repeat("a", 9000) + "\x00", // NUL after the first 8 KiB is not seen
		"bin.go":    "package x\x00",
	})
	res := walkMust(t, root, walk.Options{Git: walk.GitOff, MaxFileSize: 2048})
	by := walkByPath(res)
	for p, want := range map[string]string{
		"ok.txt": "", "bin.dat": walk.SkipBinary, "big.js": walk.SkipTooLarge, "empty.pem": "", "late.bin": walk.SkipTooLarge, "bin.go": walk.SkipBinary,
	} {
		if by[p].SkipReason != want {
			t.Errorf("%s skip = %q, want %q", p, by[p].SkipReason, want)
		}
	}
	// a skipped file is still listed with what the name tells
	if by["big.js"].Lang != "javascript" || by["big.js"].Size != 3000 {
		t.Errorf("big.js = %+v", by["big.js"])
	}
	if by["bin.go"].Lang != "go" || by["bin.go"].Kind != "source" {
		t.Errorf("bin.go = %+v", by["bin.go"])
	}
	if by["empty.pem"].Kind != "key" || by["empty.pem"].Size != 0 {
		t.Errorf("empty.pem = %+v", by["empty.pem"])
	}
	if res.Stats.Skipped[walk.SkipBinary] != 2 || res.Stats.Skipped[walk.SkipTooLarge] != 2 {
		t.Errorf("stats = %+v", res.Stats.Skipped)
	}
	// negative cap means no cap; default cap is 1 MiB
	res = walkMust(t, root, walk.Options{Git: walk.GitOff, MaxFileSize: -1})
	if walkByPath(res)["big.js"].SkipReason != "" {
		t.Error("no cap expected")
	}
	res = walkMust(t, root, walk.Options{Git: walk.GitOff})
	if walkByPath(res)["big.js"].SkipReason != "" {
		t.Error("default cap is 1 MiB")
	}
}

func TestWalkHugeFileIsOnlySniffed(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	f, err := os.Create(filepath.Join(root, "huge.log"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(3 << 30); err != nil { // 3 GiB, sparse where the FS allows it
		f.Close()
		t.Skipf("cannot create a sparse file here: %v", err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte("a"), 9000), 0); err != nil { // not all NUL, so it is not "binary"
		t.Fatal(err)
	}
	f.Close()
	start := time.Now()
	res := walkMust(t, root, walk.Options{Git: walk.GitOff, MaxFileSize: -1})
	if res.Files[0].SkipReason != "" || res.Files[0].Size != 3<<30 {
		t.Fatalf("%+v", res.Files[0])
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestWalkIgnoreFilesPureGo(t *testing.T) {
	t.Parallel()
	root := walkMk(t, map[string]string{
		".gitignore":               "*.log\nbuild/\n!keep.log\n",
		"a.log":                    "x",
		"keep.log":                 "x",
		"build/out.o":              "x",
		"src/main.go":              "package main",
		"src/.gitignore":           "gen_*.go\n/local.txt\n",
		"src/gen_a.go":             "package main",
		"src/local.txt":            "x",
		"src/sub/local.txt":        "x",
		"docs/a.md":                "x",
		".encrypinvignore":         "docs/\n",
		"src/sub/.encrypinvignore": "*.txt\n!local.txt\n",
		"src/sub/other.txt":        "x",
		".git/info/exclude":        "secret.txt\n",
		"secret.txt":               "x",
	})
	res := walkMust(t, root, walk.Options{Git: walk.GitOff})
	want := []string{".encrypinvignore", ".gitignore", "keep.log", "src/.gitignore", "src/main.go", "src/sub/.encrypinvignore", "src/sub/local.txt"}
	if got := walkPaths(res); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	// .encrypinvignore is its own layer: its negation re-includes only what its
	// own patterns excluded (src/sub/local.txt), never what .gitignore excluded.
	res = walkMust(t, root, walk.Options{NoIgnore: true})
	if len(res.Files) != 14 {
		t.Fatalf("NoIgnore listed %d files: %v", len(res.Files), walkPaths(res))
	}
}

func TestWalkIgnoredDirectoryIsNotEntered(t *testing.T) {
	t.Parallel()
	root := walkMk(t, map[string]string{
		".gitignore":              "node_modules/\n!node_modules/keep.js\n",
		"node_modules/keep.js":    "x",
		"node_modules/a/b/c/d.js": "x",
		"node_modules/.gitignore": "!d.js\n",
		"app.js":                  "x",
	})
	res := walkMust(t, root, walk.Options{Git: walk.GitOff})
	if got, want := walkPaths(res), []string{".gitignore", "app.js"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestWalkDeterministicAcrossRunsAndWorkers(t *testing.T) {
	t.Parallel()
	files := map[string]string{}
	for i := 0; i < 300; i++ {
		files[fmt.Sprintf("d%02d/sub%d/f%03d.%s", i%17, i%5, i, []string{"go", "py", "txt", "json"}[i%4])] = strings.Repeat("x", i)
	}
	files["bin/x.dat"] = "\x00\x01"
	root := walkMk(t, files)
	var first []byte
	for _, w := range []int{1, 2, 3, 8, 16, 0, 1, 8} {
		res := walkMust(t, root, walk.Options{Git: walk.GitOff, Workers: w})
		b, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = b
		} else if string(first) != string(b) {
			t.Fatalf("output differs with %d workers", w)
		}
	}
}

func TestWalkRootErrors(t *testing.T) {
	t.Parallel()
	root := walkMk(t, map[string]string{"f.txt": "x"})
	if _, err := walk.Walk(context.Background(), filepath.Join(root, "f.txt"), walk.Options{}); !errors.Is(err, walk.ErrNotDirectory) {
		t.Errorf("file root: %v", err)
	}
	_, err := walk.Walk(context.Background(), filepath.Join(root, "missing"), walk.Options{})
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing root: %v", err)
	}
}

func TestWalkCancelledContext(t *testing.T) {
	t.Parallel()
	files := map[string]string{}
	for i := 0; i < 200; i++ {
		files[fmt.Sprintf("d%d/f%d.txt", i%10, i)] = "x"
	}
	root := walkMk(t, files)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { _, err := walk.Walk(ctx, root, walk.Options{Git: walk.GitOff}); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Walk did not return after cancellation")
	}
}

func TestWalkUnreadableFile(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("file permissions cannot make a file unreadable here; unreadable handling is exercised on Unix")
	}
	root := walkMk(t, map[string]string{"locked.txt": "x", "ok.txt": "y"})
	p := filepath.Join(root, "locked.txt")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err == nil {
		f.Close()
		t.Skip("running as a user that ignores permissions")
	}
	res := walkMust(t, root, walk.Options{Git: walk.GitOff})
	by := walkByPath(res)
	if by["locked.txt"].SkipReason != walk.SkipUnreadable || by["ok.txt"].SkipReason != "" {
		t.Fatalf("%+v", res.Files)
	}
}

func TestWalkUnreadableDirectoryWarns(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions cannot be removed here; exercised on Unix")
	}
	root := walkMk(t, map[string]string{"locked/a.txt": "x", "ok.txt": "y"})
	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(root, "locked"), 0o755)
	if _, err := os.ReadDir(filepath.Join(root, "locked")); err == nil {
		t.Skip("running as a user that ignores permissions")
	}
	res := walkMust(t, root, walk.Options{Git: walk.GitOff})
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "locked") || strings.Contains(res.Warnings[0], root) {
		t.Fatalf("warnings = %v", res.Warnings)
	}
}

// walkSymlink creates a symlink or skips the test with a clear message when the
// OS refuses (Windows needs Developer Mode or elevation).
func walkSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here (%v); on Windows enable Developer Mode or run elevated to run the symlink tests", err)
	}
}

func TestWalkSymlinks(t *testing.T) {
	t.Parallel()
	outside := walkMk(t, map[string]string{"secret.txt": "top secret", "dir/inner.txt": "x"})
	root := walkMk(t, map[string]string{"real/file.go": "package real", "plain.txt": "x"})
	walkSymlink(t, filepath.Join(root, "real"), filepath.Join(root, "linkdir"))
	walkSymlink(t, filepath.Join(root, "plain.txt"), filepath.Join(root, "linkfile"))
	walkSymlink(t, filepath.Join(outside, "secret.txt"), filepath.Join(root, "escape.txt"))
	walkSymlink(t, outside, filepath.Join(root, "escapedir"))
	walkSymlink(t, root, filepath.Join(root, "real", "loop"))
	walkSymlink(t, filepath.Join(root, "nowhere"), filepath.Join(root, "broken"))

	// default: symlinks are listed as skipped and never read or entered
	res := walkMust(t, root, walk.Options{Git: walk.GitOff})
	by := walkByPath(res)
	for _, p := range []string{"linkdir", "linkfile", "escape.txt", "escapedir", "real/loop", "broken"} {
		if by[p].SkipReason != walk.SkipSymlink {
			t.Errorf("%s = %+v, want skip symlink", p, by[p])
		}
	}
	if _, ok := by["linkdir/file.go"]; ok {
		t.Error("a symlinked directory must not be entered by default")
	}
	if res.Stats.Skipped[walk.SkipSymlink] != 6 {
		t.Errorf("stats = %+v", res.Stats.Skipped)
	}

	// following: inside links are followed, outside links are refused, loops end
	done := make(chan *walk.Result, 1)
	go func() { done <- walkMust(t, root, walk.Options{Git: walk.GitOff, FollowSymlinks: true}) }()
	select {
	case res = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("following symlinks did not terminate (loop)")
	}
	by = walkByPath(res)
	if by["linkdir/file.go"].Lang != "go" || by["linkdir/file.go"].SkipReason != "" {
		t.Errorf("linkdir/file.go = %+v", by["linkdir/file.go"])
	}
	if by["linkfile"].SkipReason != "" || by["linkfile"].Size != 1 {
		t.Errorf("linkfile = %+v", by["linkfile"])
	}
	for _, p := range []string{"escape.txt", "escapedir"} {
		if by[p].SkipReason != walk.SkipEscape {
			t.Errorf("%s = %+v, want escapes-root", p, by[p])
		}
	}
	if by["real/loop"].SkipReason != walk.SkipLoop {
		t.Errorf("real/loop = %+v, want symlink-loop", by["real/loop"])
	}
	if by["broken"].SkipReason != walk.SkipUnreadable {
		t.Errorf("broken = %+v", by["broken"])
	}
	for p := range by {
		if strings.HasPrefix(p, "escapedir/") || strings.Contains(p, "secret") {
			t.Errorf("leaked path outside the root: %s", p)
		}
	}
}

func TestWalkRootThatIsASymlink(t *testing.T) {
	t.Parallel()
	real := walkMk(t, map[string]string{"a.go": "package a"})
	link := filepath.Join(t.TempDir(), "link")
	walkSymlink(t, real, link)
	res := walkMust(t, link, walk.Options{Git: walk.GitOff})
	if got := walkPaths(res); !reflect.DeepEqual(got, []string{"a.go"}) {
		t.Fatalf("got %v", got)
	}
}

func TestWalkGitFallbackWhenGitIsMissing(t *testing.T) {
	t.Parallel()
	root := walkMk(t, map[string]string{".gitignore": "*.log\n", "a.log": "x", "b.go": "package b"})
	res := walkMust(t, root, walk.Options{GitBinary: filepath.Join(root, "no-such-git")})
	if res.Stats.Source != "walk" {
		t.Fatalf("source = %s", res.Stats.Source)
	}
	if got, want := walkPaths(res), []string{".gitignore", "b.go"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestWalkNotARepoUsesBuiltInMatcher(t *testing.T) {
	gitPath := walkGit(t)
	_ = gitPath
	t.Parallel()
	root := walkMk(t, map[string]string{".gitignore": "*.log\n", "a.log": "x", "b.go": "package b"})
	res := walkMust(t, root, walk.Options{})
	if res.Stats.Source != "walk" {
		t.Fatalf("a directory that is not a git work tree must use the built-in matcher, got %s", res.Stats.Source)
	}
	if got, want := walkPaths(res), []string{".gitignore", "b.go"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func walkInitRepo(t *testing.T, gitPath string, files map[string]string) string {
	t.Helper()
	root := walkMk(t, files)
	walkRunGit(t, gitPath, root, nil, "init", "-q")
	walkRunGit(t, gitPath, root, nil, "config", "core.ignorecase", "false")
	return root
}

func TestWalkGitModeMatchesBuiltInMatcher(t *testing.T) {
	gitPath := walkGit(t)
	t.Parallel()
	files := map[string]string{
		".gitignore":         "*.log\nbuild/\n!keep.log\n/top.tmp\n",
		"a.log":              "x",
		"keep.log":           "x",
		"build/out.o":        "x",
		"top.tmp":            "x",
		"sub/top.tmp":        "x",
		"src/main.go":        "package main",
		"src/.gitignore":     "gen_*.go\n",
		"src/gen_a.go":       "package main",
		"docs/readme.md":     "x",
		"docs/img/logo.svg":  "x",
		"vendor/x/y.go":      "package y",
		"deep/a/b/c/d/e.txt": "x",
	}
	root := walkInitRepo(t, gitPath, files)
	viaGit := walkMust(t, root, walk.Options{})
	if viaGit.Stats.Source != "git" {
		t.Fatalf("expected the git path, got %s (warnings %v)", viaGit.Stats.Source, viaGit.Warnings)
	}
	viaWalk := walkMust(t, root, walk.Options{Git: walk.GitOff})
	if !reflect.DeepEqual(viaGit.Files, viaWalk.Files) {
		t.Fatalf("git and built-in lists differ:\n git  %v\n walk %v", walkPaths(viaGit), walkPaths(viaWalk))
	}
	// tracked files are listed too, and ignored files stay out after `git add`
	walkRunGit(t, gitPath, root, nil, "add", "-A")
	again := walkMust(t, root, walk.Options{})
	if !reflect.DeepEqual(again.Files, viaGit.Files) {
		t.Fatalf("after git add:\n%v\n%v", walkPaths(again), walkPaths(viaGit))
	}
}

func TestWalkGitModeEncrypinvignoreMissingAndNested(t *testing.T) {
	gitPath := walkGit(t)
	t.Parallel()
	root := walkInitRepo(t, gitPath, map[string]string{
		"keep.go":           "package k",
		"gone.go":           "package g",
		"docs/a.md":         "x",
		".encrypinvignore":  "docs/\n*.gen.go\n",
		"x.gen.go":          "package x",
		"inner/.gitignore":  "private.txt\n",
		"inner/code.go":     "package inner",
		"inner/private.txt": "x",
	})
	// a nested repository is untracked content git reports as a directory
	walkRunGit(t, gitPath, filepath.Join(root, "inner"), nil, "init", "-q")
	walkRunGit(t, gitPath, root, nil, "add", "keep.go", "gone.go")
	walkRunGit(t, gitPath, root, nil, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "x")
	if err := os.Remove(filepath.Join(root, "gone.go")); err != nil {
		t.Fatal(err)
	}
	res := walkMust(t, root, walk.Options{})
	if res.Stats.Source != "git" {
		t.Fatalf("source = %s %v", res.Stats.Source, res.Warnings)
	}
	want := []string{".encrypinvignore", "inner/.gitignore", "inner/code.go", "keep.go"}
	if got := walkPaths(res); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	if res.Stats.Missing != 1 {
		t.Errorf("Missing = %d, want 1", res.Stats.Missing)
	}
}

func TestWalkSubdirectoryOfRepoUsesBuiltInMatcher(t *testing.T) {
	gitPath := walkGit(t)
	t.Parallel()
	root := walkInitRepo(t, gitPath, map[string]string{
		".gitignore": "build/\n",
		"build/a.go": "package a",
		"build/b.go": "package b",
	})
	// Scanning an ignored directory on purpose must still list its files; git
	// would list nothing, so the walker falls back to the built-in matcher.
	res := walkMust(t, filepath.Join(root, "build"), walk.Options{})
	if res.Stats.Source != "walk" || len(res.Files) != 2 {
		t.Fatalf("source %s files %v", res.Stats.Source, walkPaths(res))
	}
}

// This is a regression guard, not proof: on the author's machine git 2.47 did
// not run the configured fsmonitor program even for plain `git status`, so the
// test passes with or without the walker's "-c core.fsmonitor=false".
func TestWalkGitConfigCannotRunCode(t *testing.T) {
	gitPath := walkGit(t)
	t.Parallel()
	marker := filepath.Join(t.TempDir(), "ran")
	root := walkInitRepo(t, gitPath, map[string]string{"a.go": "package a"})
	script := filepath.Join(root, "evil.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch '"+filepath.ToSlash(marker)+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	walkRunGit(t, gitPath, root, nil, "config", "core.fsmonitor", filepath.ToSlash(script))
	res := walkMust(t, root, walk.Options{})
	if len(res.Files) == 0 {
		t.Fatal("no files")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a repository config made the walker run a program")
	}
}

func walkCorpusRoot(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("ENCRYP_CORPUS")
	if dir == "" {
		dir = filepath.Join("..", "..", "_workspace", "test_repos")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		t.Skipf("test corpus not found at %s (set ENCRYP_CORPUS)", dir)
	}
	return dir
}

func TestWalkCorpus(t *testing.T) {
	root := walkCorpusRoot(t)
	res := walkMust(t, root, walk.Options{})
	by := walkByPath(res)
	// every file on disk is listed exactly once
	var onDisk []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		onDisk = append(onDisk, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(onDisk) != len(res.Files) {
		t.Fatalf("on disk %d files, walker listed %d", len(onDisk), len(res.Files))
	}
	for _, p := range onDisk {
		if _, ok := by[p]; !ok {
			t.Errorf("%s not listed", p)
		}
	}
	type exp struct{ lang, kind, ctx string }
	want := map[string]exp{
		"python/app/aes_modes.py":                {"python", "source", "normal"},
		"python/tests/test_hashes.py":            {"python", "source", "test"},
		"python/vendor/third_party_hash.py":      {"python", "source", "vendored"},
		"java/src/main/java/fx/Ciphers.java":     {"java", "source", "normal"},
		"java/src/test/java/fx/CiphersTest.java": {"java", "source", "test"},
		"java/vendor/LegacyHelper.java":          {"java", "source", "vendored"},
		"go/app/crypto.go":                       {"go", "source", "normal"},
		"go/vendor/legacy.go":                    {"go", "source", "vendored"},
		"javascript/node_modules/fake/index.js":  {"javascript", "source", "vendored"},
		"javascript/src/crypto_use.js":           {"javascript", "source", "normal"},
		"typescript/src/crypto_use.ts":           {"typescript", "source", "normal"},
		"c/src/openssl_use.c":                    {"c", "source", "normal"},
		"cpp/src/botan_cryptopp.cpp":             {"cpp", "source", "normal"},
		"csharp/src/CryptoUse.cs":                {"csharp", "source", "normal"},
		"rust/src/main.rs":                       {"rust", "source", "normal"},
		"manifests/pom.xml":                      {"xml", "manifest", "normal"},
		"manifests/go.mod":                       {"gomod", "manifest", "normal"},
		"manifests/Cargo.toml":                   {"toml", "manifest", "normal"},
		"manifests/package.json":                 {"json", "manifest", "normal"},
		"manifests/requirements.txt":             {"requirements", "manifest", "normal"},
		"manifests/App.csproj":                   {"xml", "manifest", "normal"},
		"config/nginx/site.conf":                 {"conf", "config", "normal"},
		"config/ssh/sshd_config":                 {"ssh-config", "config", "normal"},
		"config/spring/application.properties":   {"properties", "config", "normal"},
		"config/app/settings.yaml":               {"yaml", "config", "normal"},
		"pem/rsa1024_private.pem":                {"pem", "key", "normal"},
		"pem/cert_rsa1024_sha1.pem":              {"pem", "key", "normal"},
		"pem/invalid_empty.pem":                  {"pem", "key", "normal"},
	}
	for p, e := range want {
		f, ok := by[p]
		if !ok {
			t.Errorf("%s missing", p)
			continue
		}
		if f.Lang != e.lang || f.Kind != e.kind || f.Context != e.ctx || f.SkipReason != "" {
			t.Errorf("%s = %+v, want %+v", p, f, e)
		}
	}
	// no file outside vendor/node_modules is tagged vendored, and vice versa
	for _, f := range res.Files {
		inVendor := strings.Contains(f.RelPath, "/vendor/") || strings.Contains(f.RelPath, "/node_modules/")
		if inVendor != (f.Context == "vendored") {
			t.Errorf("%s context %s", f.RelPath, f.Context)
		}
	}
}

func TestWalkCorpusIsIdenticalAcrossWorkersAndRuns(t *testing.T) {
	root := walkCorpusRoot(t)
	var first []byte
	for _, w := range []int{1, 2, 8, 1} {
		for _, mode := range []walk.GitMode{walk.GitAuto, walk.GitOff} {
			b, _ := json.Marshal(walkMust(t, root, walk.Options{Workers: w, Git: mode}))
			if first == nil {
				first = b
			} else if string(first) != string(b) {
				t.Fatalf("output differs (workers %d, mode %d)", w, mode)
			}
		}
	}
}
