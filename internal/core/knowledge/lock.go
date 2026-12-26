package knowledge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
)

// LockAlgorithm names the hash used in the lock file.
const LockAlgorithm = "sha256"

// Lock pins every data file by hash. Editing a data file without re-locking
// makes CheckLock report it, so a change to the knowledge base is always a
// visible, reviewed step. Hashes are taken over the file with CRLF turned into
// LF, so a checkout with Windows line endings still matches.
type Lock struct {
	SchemaVersion int               `json:"schema_version"`
	Algorithm     string            `json:"algorithm"`
	Files         map[string]string `json:"files"`
}

// BuildLock hashes every data file under fsys (the lock file itself is not
// included).
func BuildLock(fsys fs.FS) (Lock, error) {
	files, err := dataFiles(fsys)
	if err != nil {
		return Lock{}, err
	}
	l := Lock{SchemaVersion: SchemaVersion, Algorithm: LockAlgorithm, Files: map[string]string{}}
	for _, name := range files {
		sum, err := hashFile(fsys, name)
		if err != nil {
			return Lock{}, err
		}
		l.Files[name] = sum
	}
	return l, nil
}

func hashFile(fsys fs.FS, name string) (string, error) {
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		return "", err
	}
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Encode returns the lock file bytes: indented JSON, sorted keys, final newline.
func (l Lock) Encode() []byte {
	b, _ := json.MarshalIndent(l, "", "  ") // a map of strings cannot fail
	return append(b, '\n')
}

// ReadLock reads and decodes LOCK.json from fsys.
func ReadLock(fsys fs.FS) (Lock, error) {
	raw, err := fs.ReadFile(fsys, LockFile)
	if err != nil {
		return Lock{}, fmt.Errorf("%s: %w", LockFile, err)
	}
	var l Lock
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return Lock{}, fmt.Errorf("%s: %w", LockFile, err)
	}
	if l.SchemaVersion != SchemaVersion {
		return Lock{}, fmt.Errorf("%s: schema_version is %d, this build reads %d", LockFile, l.SchemaVersion, SchemaVersion)
	}
	if l.Algorithm != LockAlgorithm {
		return Lock{}, fmt.Errorf("%s: algorithm is %q, this build reads %q", LockFile, l.Algorithm, LockAlgorithm)
	}
	return l, nil
}

// CheckLock compares the data files under fsys with the lock file and returns
// one problem per difference: a modified, missing or unlocked file. No
// problems means the data is exactly what was locked.
func CheckLock(fsys fs.FS) ([]string, error) {
	locked, err := ReadLock(fsys)
	if err != nil {
		return nil, err
	}
	actual, err := BuildLock(fsys)
	if err != nil {
		return nil, err
	}
	var out []string
	for name, want := range locked.Files {
		got, ok := actual.Files[name]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("%s: in the lock file but missing from the data", name))
		case got != want:
			out = append(out, fmt.Sprintf("%s: modified since it was locked (re-run `encrypp-inv knowledge lock` after review)", name))
		}
	}
	for name := range actual.Files {
		if _, ok := locked.Files[name]; !ok {
			out = append(out, fmt.Sprintf("%s: not in the lock file", name))
		}
	}
	sort.Strings(out)
	return out, nil
}
