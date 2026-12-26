package main

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"encrypinv/internal/datasync"
)

// The static kind: any folder of files, published under <address>/<into>/ and
// checked by SHA-256 only. It is for files no app updates itself from (guides,
// sample data, downloads for people). It shows the whole shape of a release
// kind: build into the staging folder, verify that folder, check it live.

var (
	staticName     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,39}$`)
	staticSegment  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	staticReserved = map[string]bool{"data": true, "demo": true, "fonts": true}
)

const sumsFile = "SHA256SUMS"

func (a *app) staticRelease(args []string) error {
	fs := flag.NewFlagSet("static", flag.ContinueOnError)
	into := fs.String("into", "", "folder name under the public address, for example docs")
	from := fs.String("from", "", "folder with the files to publish")
	version := fs.String("version", "", "a label for this publication, for example 2027.1 or 2027-01-15")
	summary := fs.String("summary", "", "one line for the report")
	dry := fs.Bool("dry-run", false, "build and verify only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !staticName.MatchString(*into) || staticReserved[*into] {
		return errors.New("static needs -into with a plain folder name (letters, digits, . _ -), not data, demo or fonts")
	}
	if !staticName.MatchString(*version) || *summary == "" || *from == "" {
		return errors.New("static needs -from <folder>, -version (a plain label) and -summary")
	}
	if st, err := os.Stat(*from); err != nil || !st.IsDir() {
		return fmt.Errorf("-from %s is not a folder", *from)
	}
	root, err := a.repoRoot()
	if err != nil {
		return err
	}
	a.runVersion, a.runDry = *version, *dry
	var commit string
	if err := a.timed("Commit checks (on main, clean tree)", func() (e error) {
		commit, e = a.preflight(root, "", *dry)
		return
	}); err != nil {
		return a.fail("Commit checks", err)
	}
	if !*dry {
		a.notify(a.cfg.Hook, a.startMessage("Static files "+*into, *version, commit))
	}
	var staging string
	err = a.timed("Copy the files and write the checksum list", func() (e error) {
		staging, e = a.stage(root, func(dir string) error {
			target := filepath.Join(dir, *into)
			if err := os.RemoveAll(target); err != nil {
				return err
			}
			if err := copyTree(*from, target); err != nil {
				return err
			}
			if _, err := os.Stat(filepath.Join(target, sumsFile)); err != nil {
				if err := writeSums(target); err != nil {
					return err
				}
			}
			return a.signStatic(target)
		})
		return
	})
	if err != nil {
		return a.fail("Build", err)
	}
	if err := a.timed("Verify the checksum list", func() error { return a.verified(staging, a.verifyStaticSigned(filepath.Join(staging, *into))) }); err != nil {
		return a.fail("Verify", err)
	}
	if *dry {
		a.logf("dry run finished: %s is built and verified, nothing was deployed", staging)
		return nil
	}
	label := "static-" + *into + "-" + *version
	return a.ship(root, label, staging, commit, *version, *summary, false, func() error {
		return a.checkLiveStatic(staging, *into)
	}, nil)
}

// signStatic signs the checksum list when a signing key is configured, so a
// folder of any kind of files can carry the same SHA256SUMS.sig as an app release.
func (a *app) signStatic(dir string) error {
	if a.cfg.Key == "" {
		return nil
	}
	raw, err := os.ReadFile(a.cfg.Key)
	if err != nil {
		return fmt.Errorf("signing key: %w", err)
	}
	key, err := datasync.ParsePrivateKey(raw)
	if err != nil {
		return fmt.Errorf("signing key: %w", err)
	}
	return datasync.SignSums(dir, datasync.ReleaseNamespace, key)
}

// verifyStaticSigned is verifyStatic plus the signature check when the folder carries one.
func (a *app) verifyStaticSigned(dir string) error {
	if err := verifyStatic(dir); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, datasync.SumsSigFile)); err == nil {
		return datasync.VerifySums(dir, datasync.ReleaseNamespace, a.cfg.Keys)
	}
	return nil
}

// writeSums writes SHA256SUMS for every file in dir.
func writeSums(dir string) error {
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if name := filepath.ToSlash(rel); name == sumsFile || name == datasync.SumsSigFile {
			return nil // the list never lists itself or its signature
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		lines = append(lines, fmt.Sprintf("%x  %s", sha256.Sum256(b), filepath.ToSlash(rel)))
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(lines)
	return os.WriteFile(filepath.Join(dir, sumsFile), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// readSums parses SHA256SUMS ("<hex>  <relative path>") into path -> hash.
func readSums(raw []byte) (map[string]string, error) {
	out := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		hash, name, ok := strings.Cut(strings.TrimSpace(l), "  ")
		if !ok || len(hash) != 64 || name == "" {
			return nil, fmt.Errorf("bad line in %s: %q", sumsFile, l)
		}
		if path.Clean(name) != name || path.IsAbs(name) {
			return nil, fmt.Errorf("%s names %q, which is not a plain relative path", sumsFile, name)
		}
		for _, seg := range strings.Split(name, "/") {
			if !staticSegment.MatchString(seg) {
				return nil, fmt.Errorf("%s names %q: %q is not a plain file name", sumsFile, name, seg)
			}
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("%s lists %s twice", sumsFile, name)
		}
		out[name] = hash
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s lists no files", sumsFile)
	}
	return out, nil
}

// verifyStatic checks that the folder and its checksum list say the same thing:
// every listed file is there with that hash, and no file is unlisted.
func verifyStatic(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, sumsFile))
	if err != nil {
		return err
	}
	want, err := readSums(raw)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if rel == sumsFile || rel == datasync.SumsSigFile {
			return nil
		}
		hash, listed := want[rel]
		if !listed {
			return fmt.Errorf("%s is in the folder but not in %s", rel, sumsFile)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if len(b) == 0 || int64(len(b)) > datasync.MaxDownloadBytes {
			return fmt.Errorf("%s must be between 1 byte and %d MiB", rel, datasync.MaxDownloadBytes>>20)
		}
		if fmt.Sprintf("%x", sha256.Sum256(b)) != hash {
			return fmt.Errorf("%s does not match its hash in %s", rel, sumsFile)
		}
		seen[rel] = true
		return nil
	})
	if err != nil {
		return err
	}
	for name := range want {
		if !seen[name] {
			return fmt.Errorf("%s lists %s, which is not in the folder", sumsFile, name)
		}
	}
	return nil
}

// checkLiveStatic downloads every listed file from the public address and
// compares size and hash, like a visitor would.
func (a *app) checkLiveStatic(dir, into string) error {
	root := filepath.Join(dir, into)
	raw, err := os.ReadFile(filepath.Join(root, sumsFile))
	if err != nil {
		return err
	}
	want, _ := readSums(raw)
	top, err := datasync.NewFetcher(a.cfg.Base + "/" + into)
	if err != nil {
		return err
	}
	if err := a.sameLive(top, root, sumsFile, into+"/"+sumsFile); err != nil {
		return err
	}
	if _, serr := os.Stat(filepath.Join(root, datasync.SumsSigFile)); serr == nil {
		if err := a.sameLive(top, root, datasync.SumsSigFile, into+"/"+datasync.SumsSigFile); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(n)))
		if err != nil {
			return err
		}
		sub := a.cfg.Base + "/" + into
		if d := path.Dir(n); d != "." {
			sub += "/" + d
		}
		f, err := datasync.NewFetcher(sub)
		if err != nil {
			return err
		}
		if _, err := f.File(a.ctx, path.Base(n), int64(len(b)), want[n], nil); err != nil {
			return fmt.Errorf("%s/%s: %w", into, n, err)
		}
	}
	a.logf("live check: %s and all %d files under /%s download with the listed hash", sumsFile, len(names), into)
	return nil
}
