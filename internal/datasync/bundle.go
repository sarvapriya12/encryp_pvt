package datasync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"testing/fstest"

	"encrypinv/internal/core/knowledge"
)

// Limits on a bundle. A bundle is data only: JSON files under the knowledge
// layout, nothing executable, nothing outside the layout.
const (
	BundleFormat   = 1
	MaxBundleBytes = 32 << 20 // whole bundle file
	MaxBundleFiles = 256
	MaxFileBytes   = 16 << 20
)

type bundleDoc struct {
	Format int          `json:"format"`
	Files  []bundleFile `json:"files"` // sorted by path
}

type bundleFile struct {
	Path    string `json:"path"`
	Content string `json:"content"` // the file's exact text
}

var segRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// validBundlePath accepts only relative slash paths of one to three segments
// ending in .json (entities/hash.json, relations.json, LOCK.json).
func validBundlePath(p string) bool {
	segs := strings.Split(p, "/")
	if len(segs) > 3 {
		return false
	}
	for _, s := range segs {
		if !segRE.MatchString(s) {
			return false
		}
	}
	return strings.HasSuffix(p, ".json")
}

// ValidateData checks a knowledge data tree: full load validation plus the
// lock file. Data that fails is never activated.
func ValidateData(fsys fs.FS) error {
	if _, err := knowledge.Load(fsys); err != nil {
		return fmt.Errorf("data does not validate: %w", err)
	}
	problems, err := knowledge.CheckLock(fsys)
	if err != nil {
		return fmt.Errorf("lock file: %w", err)
	}
	if len(problems) > 0 {
		return fmt.Errorf("lock file does not match the data: %s", strings.Join(problems, "; "))
	}
	return nil
}

// BuildBundle packs every .json file of a knowledge data tree into one
// bundle file. The tree must validate and match its lock file first. The
// output depends only on the file contents, so anyone can rebuild it from the
// public data and compare hashes.
func BuildBundle(fsys fs.FS) ([]byte, error) {
	if err := ValidateData(fsys); err != nil {
		return nil, err
	}
	var doc bundleDoc
	doc.Format = BundleFormat
	var total int
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !validBundlePath(p) {
			return fmt.Errorf("%s: not a path a bundle may carry", p)
		}
		raw, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		if len(raw) > MaxFileBytes {
			return fmt.Errorf("%s: %d bytes exceeds the %d byte limit", p, len(raw), MaxFileBytes)
		}
		total += len(raw)
		doc.Files = append(doc.Files, bundleFile{Path: p, Content: string(raw)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(doc.Files) > MaxBundleFiles || total > MaxBundleBytes/2 {
		return nil, errors.New("data tree is too large for a bundle")
	}
	sort.Slice(doc.Files, func(i, j int) bool { return doc.Files[i].Path < doc.Files[j].Path })
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if buf.Len() > MaxBundleBytes {
		return nil, errors.New("bundle exceeds the size limit")
	}
	return buf.Bytes(), nil
}

// BundleHash returns the lower-case hex SHA-256 of bundle bytes.
func BundleHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyBundle checks bundle bytes against the signed manifest: exact size,
// then SHA-256. Do this before parsing the bundle at all.
func VerifyBundle(m *Manifest, bundle []byte) error {
	if int64(len(bundle)) != m.Bundle.Size {
		return verr(ErrBundle, "size is %d, the signed manifest says %d", len(bundle), m.Bundle.Size)
	}
	if got := BundleHash(bundle); got != m.Bundle.SHA256 {
		return verr(ErrBundle, "sha256 is %s, the signed manifest says %s", got, m.Bundle.SHA256)
	}
	return nil
}

// UnpackBundle parses a bundle into an in-memory file tree. It enforces the
// path, count and size limits, rejects duplicate paths and unknown fields, and
// never touches the disk, so a hostile bundle cannot write outside anything.
func UnpackBundle(raw []byte) (fstest.MapFS, error) {
	if len(raw) == 0 || len(raw) > MaxBundleBytes {
		return nil, fmt.Errorf("bundle is %d bytes (limit %d)", len(raw), MaxBundleBytes)
	}
	var doc bundleDoc
	if err := strictJSON(raw, &doc); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if doc.Format != BundleFormat {
		return nil, fmt.Errorf("bundle format %d, this tool reads %d", doc.Format, BundleFormat)
	}
	if len(doc.Files) == 0 || len(doc.Files) > MaxBundleFiles {
		return nil, fmt.Errorf("bundle holds %d files (allowed 1..%d)", len(doc.Files), MaxBundleFiles)
	}
	out := fstest.MapFS{}
	total := 0
	for _, f := range doc.Files {
		if !validBundlePath(f.Path) {
			return nil, fmt.Errorf("bundle path %q is not allowed", f.Path)
		}
		if _, dup := out[f.Path]; dup {
			return nil, fmt.Errorf("bundle path %q appears twice", f.Path)
		}
		if len(f.Content) > MaxFileBytes {
			return nil, fmt.Errorf("bundle file %q is too large", f.Path)
		}
		total += len(f.Content)
		if total > MaxBundleBytes {
			return nil, errors.New("bundle content exceeds the size limit")
		}
		out[f.Path] = &fstest.MapFile{Data: []byte(f.Content), Mode: 0o444}
	}
	// A file name may not also be a directory name (a.json and a.json/b.json).
	for p := range out {
		segs := strings.Split(p, "/")
		for i := 1; i < len(segs); i++ {
			if _, clash := out[strings.Join(segs[:i], "/")]; clash {
				return nil, fmt.Errorf("bundle path %q sits below another file", p)
			}
		}
	}
	return out, nil
}
