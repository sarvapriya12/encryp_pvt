package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ExtractApp reads the programs named in programs out of a release archive
// (zip for Windows, tar.gz elsewhere). Only entries with exactly those file
// names (with ".exe" on Windows) are taken, whatever folders an archive claims,
// so no entry can write anywhere else. The result is keyed by program name.
func ExtractApp(archive []byte, name string, programs []string) (map[string][]byte, error) {
	want := map[string]bool{}
	for _, p := range programs {
		want[p] = true
	}
	out := map[string][]byte{}
	keep := func(entry string, r io.Reader, size int64) error {
		base := strings.TrimSuffix(entry, ".exe")
		if !want[base] {
			return nil
		}
		if size > MaxProgramBytes {
			return fmt.Errorf("%s is larger than %d bytes", entry, int64(MaxProgramBytes))
		}
		b, err := io.ReadAll(io.LimitReader(r, MaxProgramBytes+1))
		if err != nil {
			return err
		}
		if int64(len(b)) > MaxProgramBytes {
			return fmt.Errorf("%s is larger than %d bytes", entry, int64(MaxProgramBytes))
		}
		if _, dup := out[base]; dup {
			return fmt.Errorf("%s appears twice", entry)
		}
		out[base] = b
		return nil
	}
	switch {
	case strings.HasSuffix(name, ".zip"):
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			err = keep(f.Name, rc, int64(f.UncompressedSize64))
			rc.Close()
			if err != nil {
				return nil, err
			}
		}
	case strings.HasSuffix(name, ".tar.gz"):
		gz, err := gzip.NewReader(bytes.NewReader(archive))
		if err != nil {
			return nil, err
		}
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			if err := keep(h.Name, tr, h.Size); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("unknown archive type %q", name)
	}
	if len(out[AppProgram]) == 0 {
		return nil, errors.New("the archive does not hold the app")
	}
	return out, nil
}

// Swap is one program to replace: the file to put in place and where.
type Swap struct {
	Path string
	Data []byte
}

// ReplaceExecutables puts new programs in place of the running ones. Each new
// file is written beside the old one first; then the old one is renamed to
// <name>.old and the new one to <name>. Renaming works while a program runs
// (Windows refuses to overwrite or delete a running program but lets it be
// renamed), so the app can replace itself. If any step fails everything is put
// back as it was. The .old files are removed by CleanOld, the next time the app
// starts (Windows keeps the running one locked until it exits).
func ReplaceExecutables(swaps []Swap) error {
	var staged []string
	cleanStaged := func() {
		for _, p := range staged {
			os.Remove(p)
		}
	}
	for _, s := range swaps {
		tmp := s.Path + ".new"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			cleanStaged()
			return fmt.Errorf("cannot write next to %s: %w", s.Path, err)
		}
		staged = append(staged, tmp)
		_, werr := f.Write(s.Data)
		if serr := f.Sync(); werr == nil {
			werr = serr
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			cleanStaged()
			return fmt.Errorf("cannot write %s: %w", tmp, werr)
		}
	}
	type done struct{ path string }
	var swapped []done
	rollback := func() {
		for i := len(swapped) - 1; i >= 0; i-- {
			p := swapped[i].path
			os.Remove(p)
			if _, err := os.Stat(p + ".old"); err == nil {
				os.Rename(p+".old", p)
			}
		}
		cleanStaged()
	}
	for _, s := range swaps {
		old := s.Path + ".old"
		os.Remove(old) // a leftover of an earlier update; fails harmlessly while it still runs
		if _, err := os.Stat(s.Path); err == nil {
			if err := os.Rename(s.Path, old); err != nil {
				rollback()
				return fmt.Errorf("cannot move %s aside: %w", s.Path, err)
			}
		}
		if err := os.Rename(s.Path+".new", s.Path); err != nil {
			if _, e := os.Stat(old); e == nil {
				os.Rename(old, s.Path)
			}
			rollback()
			return fmt.Errorf("cannot put the new %s in place: %w", s.Path, err)
		}
		swapped = append(swapped, done{s.Path})
	}
	return nil
}

// CleanOld removes what an earlier update left beside the given programs. It
// never fails: a file still in use is left for next time.
func CleanOld(paths ...string) {
	for _, p := range paths {
		os.Remove(p + ".old")
		os.Remove(p + ".new")
	}
}
