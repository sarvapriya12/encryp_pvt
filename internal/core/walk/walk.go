// Package walk lists the files of a repository safely, quickly and
// deterministically, and classifies each one: language, kind (source,
// manifest, config, key, doc, other), context tag (normal, test, vendored) and
// the reason it was skipped, if any.
//
// It reads files but never executes them, never follows symlinks unless asked,
// and never lets a path leave the root. Output order and content do not depend
// on the number of workers or on timing. The package knows nothing about flags
// or stdout.
package walk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"syscall"

	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/utils"
)

// Skip reasons. A skipped file is still listed (with its path, size, and what
// can be told from the name) so nothing disappears silently.
const (
	SkipBinary     = "binary"       // NUL byte in the first 8 KiB
	SkipTooLarge   = "too-large"    // larger than Options.MaxFileSize
	SkipUnreadable = "unreadable"   // open or read failed
	SkipSymlink    = "symlink"      // a symlink and FollowSymlinks is off
	SkipEscape     = "escapes-root" // a followed symlink points outside the root
	SkipLoop       = "symlink-loop" // a followed symlink to a directory already walked
	SkipIrregular  = "irregular"    // socket, device, pipe, junction, other non-regular file
)

// DefaultMaxFileSize is the default size cap (1 MiB) when Options.MaxFileSize
// is 0. A negative value disables the cap.
const DefaultMaxFileSize int64 = 1 << 20

// headSize is how much of each file is read for the binary check and sniffing.
const headSize = 8192

// GitMode selects how the file list is produced.
type GitMode int

const (
	// GitAuto uses `git ls-files` when git is installed and the root is the top
	// level of a work tree, and the built-in matcher otherwise.
	GitAuto GitMode = iota
	// GitOff always uses the built-in matcher.
	GitOff
)

// Options configures Walk. The zero value is a sensible default.
type Options struct {
	// MaxFileSize is the largest file that is not skipped as too-large. Zero
	// means DefaultMaxFileSize, a negative value means no cap.
	MaxFileSize int64
	// Workers is the number of classification workers. Zero means
	// min(GOMAXPROCS, 8). The result never depends on it.
	Workers int
	// Git selects the ignore strategy (see GitMode).
	Git GitMode
	// GitBinary is the git executable; empty means "git" from PATH.
	GitBinary string
	// FollowSymlinks follows symlinks that stay inside the root. Off by default.
	FollowSymlinks bool
	// NoIgnore lists every file except .git: no .gitignore, no git, no
	// .encrypinvignore.
	NoIgnore bool
	// KeepIgnored selects regular files that a .gitignore excludes and that are
	// to be named in Result.GitIgnored. They are never listed in Result.Files.
	// It is only asked when the list does not come from git, where a committed
	// file that matches a .gitignore rule cannot be told from an untracked one.
	KeepIgnored func(rel string) bool
}

// File is one listed file.
type File struct {
	RelPath    string `json:"path"` // repo-relative, forward slashes
	Lang       string `json:"lang"`
	Kind       string `json:"kind"`
	Context    string `json:"context"`
	Size       int64  `json:"size"`
	SkipReason string `json:"skip_reason,omitempty"`
}

// Stats summarises a walk.
type Stats struct {
	// Source is "git" when the list came from git ls-files, "walk" otherwise.
	Source string `json:"source"`
	Files  int    `json:"files"`
	// Skipped counts files by skip reason (only reasons that occurred).
	Skipped map[string]int `json:"skipped"`
	// Missing counts tracked files git listed that are not on disk.
	Missing int `json:"missing"`
}

// Result is the outcome of Walk.
type Result struct {
	// Files is sorted by RelPath (byte order).
	Files []File `json:"files"`
	Stats Stats  `json:"stats"`
	// Warnings are non-fatal problems (unreadable directory, git failure that
	// forced the fallback), sorted. They never contain absolute paths.
	Warnings []string `json:"warnings"`
	// GitIgnored are the .gitignore-excluded paths Options.KeepIgnored selected,
	// sorted.
	GitIgnored []string `json:"-"`
}

// ErrNotDirectory is returned when the root is not a directory.
var ErrNotDirectory = errors.New("not a directory")

// candidate is a file found by discovery, before classification.
type candidate struct {
	rel  string // repo-relative slash path
	abs  string // path to open
	size int64
	skip string // pre-decided skip reason (symlink, irregular, ...)
}

// Walk lists and classifies the files under root.
func Walk(ctx context.Context, root string, opts Options) (*Result, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("walk: %w", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, rootError(root, err)
	}
	info, err := os.Stat(real)
	if err != nil {
		return nil, rootError(root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("walk: %s: %w", root, ErrNotDirectory)
	}
	if opts.MaxFileSize == 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers > DefaultWorkerCap {
			workers = DefaultWorkerCap
		}
	}

	d := &discoverer{root: real, opts: opts}
	source := "walk"
	var cands []candidate
	if !opts.NoIgnore && opts.Git == GitAuto {
		var ok bool
		cands, ok, err = d.viaGit(ctx)
		if err != nil {
			return nil, err
		}
		if ok {
			source = "git"
		}
	}
	if source == "walk" {
		cands, err = d.viaWalk(ctx)
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sort.Slice(cands, func(i, j int) bool { return cands[i].rel < cands[j].rel })
	cands = dedupe(cands)

	files := make([]File, len(cands))
	classify(ctx, cands, files, opts.MaxFileSize, workers)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	stats := Stats{Source: source, Files: len(files), Skipped: map[string]int{}, Missing: d.missing}
	for _, f := range files {
		if f.SkipReason != "" {
			stats.Skipped[f.SkipReason]++
		}
	}
	warnings := append([]string{}, d.warnings...)
	sort.Strings(warnings)
	sort.Strings(d.kept)
	return &Result{Files: files, Stats: stats, Warnings: warnings, GitIgnored: d.kept}, nil
}

func dedupe(c []candidate) []candidate {
	out := c[:0]
	for i, x := range c {
		if i > 0 && x.rel == c[i-1].rel {
			continue
		}
		out = append(out, x)
	}
	return out
}

// classify fills files[i] from cands[i] with a bounded worker pool. Each result
// goes to its own slot, so the output is independent of scheduling.
func classify(ctx context.Context, cands []candidate, files []File, maxSize int64, workers int) {
	if workers > len(cands) {
		workers = len(cands)
	}
	if workers < 1 {
		return
	}
	idx := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, headSize)
			for i := range idx {
				files[i] = classifyOne(cands[i], maxSize, buf)
			}
		}()
	}
feed:
	for i := range cands {
		select {
		case idx <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(idx)
	wg.Wait()
}

func classifyOne(c candidate, maxSize int64, buf []byte) File {
	f := File{RelPath: c.rel, Size: c.size, SkipReason: c.skip}
	var head []byte
	if c.skip == "" {
		var err error
		head, f.Size, err = readHead(c.abs, buf)
		switch {
		case err != nil:
			f.SkipReason = SkipUnreadable
			head = nil
			f.Size = c.size
		case utils.IsBinary(head) && !binaryKeyFile(c.rel, head):
			f.SkipReason = SkipBinary
		case maxSize > 0 && f.Size > maxSize:
			f.SkipReason = SkipTooLarge
		}
	}
	f.Lang, f.Kind, f.Context = Classify(c.rel, head)
	return f
}

// binaryKeyFile reports whether a binary file is one the key or keystore
// readers parse: a DER certificate/key (ASN.1 SEQUENCE), or a keystore
// classified by extension or magic bytes.
func binaryKeyFile(rel string, head []byte) bool {
	lang, kind, _ := Classify(rel, head)
	if kind != KindKey {
		return false
	}
	switch langpkg.Get(lang).BinaryKey {
	case "sequence":
		return len(head) > 1 && head[0] == 0x30 // an ASN.1 SEQUENCE
	case "always":
		return true
	}
	return false
}

// readHead opens a regular file and reads up to len(buf) bytes. It returns the
// head (aliasing buf) and the size from the open handle.
func readHead(path string, buf []byte) ([]byte, int64, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !st.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", path)
	}
	n, err := io.ReadFull(fh, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, 0, err
	}
	return buf[:n], st.Size(), nil
}

// relOf converts an absolute path under root to a repo-relative slash path and
// rejects anything that is not strictly inside root.
func relOf(root, p string) (string, error) {
	rel, err := utils.RelSlash(root, p)
	if err != nil {
		return "", err
	}
	if rel == "." || rel == "" {
		return "", fs.ErrInvalid
	}
	return rel, nil
}

// rootError wraps a failure to reach the scan root. A path that goes through a
// file ("file.py/x") fails with ENOTDIR on Unix, and is reported the same as a
// root that is not a directory, not as a runtime error.
func rootError(root string, err error) error {
	if errors.Is(err, syscall.ENOTDIR) {
		return fmt.Errorf("walk: %s: %w", root, ErrNotDirectory)
	}
	return fmt.Errorf("walk: %w", err)
}
