package datasync

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"encrypinv/internal/core/knowledge"
)

// Cache layout under Options.Dir (normally <UserCacheDir>/encryp-inv/data):
//
//	state.json                 active and previous version (the commit point)
//	bundles/<version>/         manifest.json and bundle.json exactly as downloaded
//	pending-manifest.json      newest verified manifest seen by an update check
//	last-check                 RFC 3339 time of the last update check attempt
//
// Only the manifest and the bundle are stored. The data is unpacked in memory
// on every load, after re-verifying the signature and the bundle hash, so a
// file edited inside the cache is detected and the baseline is used instead.
const (
	stateFile   = "state.json"
	pendingFile = "pending-manifest.json"
	checkFile   = "last-check"
	bundlesDir  = "bundles"
	stateSchema = 1
)

// Options configures a Store. Everything the store needs from the process is
// passed in: it reads no environment variable and no global.
type Options struct {
	Dir             string // cache directory owned by this package
	Baseline        fs.FS  // knowledge data compiled into the binary
	BaselineVersion string // its version; "" means older than any download
	Keys            []ed25519.PublicKey
	ToolVersion     string
	Now             func() time.Time
}

// Store is the cache plus the baseline fallback.
type Store struct {
	opt Options
}

// NewStore returns a store. Nothing is read or created until it is used.
func NewStore(o Options) *Store {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Store{opt: o}
}

// Dir returns the cache directory.
func (s *Store) Dir() string { return s.opt.Dir }

type state struct {
	SchemaVersion int    `json:"schema_version"`
	Active        string `json:"active,omitempty"`   // "" means the baseline
	Previous      string `json:"previous,omitempty"` // kept for an explicit rollback
}

func (s *Store) path(parts ...string) string {
	return filepath.Join(append([]string{s.opt.Dir}, parts...)...)
}

func (s *Store) readState() (state, error) {
	raw, err := os.ReadFile(s.path(stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return state{SchemaVersion: stateSchema}, nil
	}
	if err != nil {
		return state{}, err
	}
	var st state
	if err := strictJSON(raw, &st); err != nil {
		return state{}, fmt.Errorf("%s: %w", stateFile, err)
	}
	if st.SchemaVersion != stateSchema {
		return state{}, fmt.Errorf("%s: schema_version %d is not %d", stateFile, st.SchemaVersion, stateSchema)
	}
	for _, v := range []string{st.Active, st.Previous} {
		if v == "" {
			continue
		}
		if _, err := ParseVersion(v); err != nil { // also keeps path separators out of directory names
			return state{}, fmt.Errorf("%s: %w", stateFile, err)
		}
	}
	return st, nil
}

func (s *Store) writeState(st state) error {
	st.SchemaVersion = stateSchema
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return s.writeAtomic(s.path(stateFile), append(b, '\n'))
}

// writeAtomic writes through a temporary file in the same directory and
// renames it into place, so a reader sees the old or the new file, never half.
func (s *Store) writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	if werr == nil {
		werr = tmp.Sync()
	}
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(name)
		if werr != nil {
			return werr
		}
		return cerr
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func (s *Store) policy(current string, allowExpired bool) Policy {
	return Policy{
		Keys: s.opt.Keys, Now: s.opt.Now(), ToolVersion: s.opt.ToolVersion,
		SchemaVersion: knowledge.SchemaVersion, CurrentVersion: current, AllowExpired: allowExpired,
	}
}

// Source names where the data in use comes from.
const (
	SourceBaseline = "baseline"
	SourceCache    = "cache"
)

// Loaded is the data a run should use.
type Loaded struct {
	FS       fs.FS
	Source   string    // SourceBaseline or SourceCache
	Version  string    // version of the data in use
	Manifest *Manifest // nil for the baseline
	Note     string    // informational: why the cached data is not in use (harmless)
	Problem  string    // the cache is damaged or fails verification; the baseline is used instead
}

// Load returns the data in use: the active cached bundle when it is newer than
// the baseline and still verifies, otherwise the baseline. It never fails: the
// baseline is always there, and an expired manifest does not matter here
// (expiry blocks updates only).
func (s *Store) Load() Loaded {
	base := Loaded{FS: s.opt.Baseline, Source: SourceBaseline, Version: s.opt.BaselineVersion}
	st, err := s.readState()
	if err != nil {
		base.Problem = "cache state unreadable, using the built-in data: " + err.Error()
		return base
	}
	if st.Active == "" {
		return base
	}
	if s.opt.BaselineVersion != "" {
		if c, _ := CompareVersions(st.Active, s.opt.BaselineVersion); c <= 0 {
			base.Note = fmt.Sprintf("cached data %s is not newer than the built-in %s, using the built-in data", st.Active, s.opt.BaselineVersion)
			return base
		}
	}
	fsys, m, err := s.loadBundle(st.Active)
	if err != nil {
		base.Problem = fmt.Sprintf("cached data %s failed verification, using the built-in data: %v", st.Active, err)
		return base
	}
	return Loaded{FS: fsys, Source: SourceCache, Version: m.Version, Manifest: m}
}

// loadBundle re-verifies one cached bundle from the signed manifest down.
func (s *Store) loadBundle(version string) (fs.FS, *Manifest, error) {
	dir := s.path(bundlesDir, version)
	rawM, err := readCapped(filepath.Join(dir, ManifestFile), MaxManifestBytes)
	if err != nil {
		return nil, nil, err
	}
	m, err := VerifyManifest(rawM, s.policy("", true))
	if err != nil {
		return nil, nil, err
	}
	if m.Version != version {
		return nil, nil, fmt.Errorf("directory %s holds manifest version %s", version, m.Version)
	}
	rawB, err := readCapped(filepath.Join(dir, "bundle.json"), MaxBundleBytes)
	if err != nil {
		return nil, nil, err
	}
	if err := VerifyBundle(m, rawB); err != nil {
		return nil, nil, err
	}
	fsys, err := UnpackBundle(rawB)
	if err != nil {
		return nil, nil, err
	}
	return fsys, m, nil
}

func readCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), limit)
	}
	return b, nil
}

// Current is the version of the data in use.
func (s *Store) Current() string { return s.Load().Version }

// Install verifies a manifest and bundle and, if every check passes, makes
// them the active data. Checks: signature, expiry, schema, tool version,
// rollback (strictly newer than the data in use), bundle size and SHA-256,
// bundle layout, and full knowledge validation including the lock file.
// If the manifest equals the data in use it returns the manifest and an error
// satisfying errors.Is(err, ErrUpToDate). Nothing on disk changes on error.
func (s *Store) Install(manifestRaw, bundle []byte) (*Manifest, error) {
	m, err := VerifyManifest(manifestRaw, s.policy(s.Current(), false))
	if err != nil {
		return m, err
	}
	if err := VerifyBundle(m, bundle); err != nil {
		return nil, err
	}
	fsys, err := UnpackBundle(bundle)
	if err != nil {
		return nil, verr(ErrBundle, "%v", err)
	}
	if err := ValidateData(fsys); err != nil {
		return nil, verr(ErrBundle, "%v", err)
	}
	if err := s.activate(m, manifestRaw, bundle); err != nil {
		return nil, err
	}
	return m, nil
}

// PreCheck verifies a manifest against the data in use without installing, so
// an update can stop before downloading a bundle it would reject anyway.
func (s *Store) PreCheck(manifestRaw []byte) (*Manifest, error) {
	return VerifyManifest(manifestRaw, s.policy(s.Current(), false))
}

func (s *Store) activate(m *Manifest, manifestRaw, bundle []byte) error {
	root := s.opt.Dir
	if err := os.MkdirAll(filepath.Join(root, bundlesDir), 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(root, "staging-")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(stage)
		}
	}()
	if err := os.WriteFile(filepath.Join(stage, ManifestFile), manifestRaw, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "bundle.json"), bundle, 0o600); err != nil {
		return err
	}
	st, err := s.readState()
	if err != nil {
		st = state{SchemaVersion: stateSchema} // unreadable state is replaced
	}
	target := s.path(bundlesDir, m.Version)
	if err := os.RemoveAll(target); err != nil {
		return err
	}
	if err := os.Rename(stage, target); err != nil {
		return err
	}
	committed = true
	old := st.Active
	st.Previous, st.Active = old, m.Version
	if err := s.writeState(st); err != nil {
		return err
	}
	s.prune(st)
	_ = s.ClearPending()
	return nil
}

// prune removes cached bundles that are neither active nor previous, and
// leftovers of interrupted installs.
func (s *Store) prune(st state) {
	if entries, err := os.ReadDir(s.path(bundlesDir)); err == nil {
		for _, e := range entries {
			if e.Name() != st.Active && e.Name() != st.Previous {
				_ = os.RemoveAll(s.path(bundlesDir, e.Name()))
			}
		}
	}
	if entries, err := os.ReadDir(s.opt.Dir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "staging-") || strings.HasPrefix(e.Name(), ".tmp-") {
				_ = os.RemoveAll(s.path(e.Name()))
			}
		}
	}
}

// Rollback swaps the active and the previous version, by explicit choice.
// An empty side means the baseline, so a user can return to the built-in data
// and forward again. The target bundle must still verify.
func (s *Store) Rollback() (to string, err error) {
	st, err := s.readState()
	if err != nil {
		return "", err
	}
	if st.Active == "" && st.Previous == "" {
		return "", errors.New("nothing to roll back: only the built-in data is in use and no earlier version is kept")
	}
	if st.Previous != "" {
		if _, _, err := s.loadBundle(st.Previous); err != nil {
			return "", fmt.Errorf("the previous version %s no longer verifies: %w", st.Previous, err)
		}
	}
	st.Active, st.Previous = st.Previous, st.Active
	if err := s.writeState(st); err != nil {
		return "", err
	}
	if st.Active == "" {
		return SourceBaseline, nil
	}
	return st.Active, nil
}

// Versions reports the active and previous versions recorded in the cache
// ("" means the baseline or none).
func (s *Store) Versions() (active, previous string) {
	st, err := s.readState()
	if err != nil {
		return "", ""
	}
	return st.Active, st.Previous
}

// ---- update-check bookkeeping (notice) ----

// LastCheck returns when the last update check was attempted.
func (s *Store) LastCheck() (time.Time, bool) {
	raw, err := readCapped(s.path(checkFile), 64)
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// MarkChecked records an update check attempt (successful or not), so a user
// who is offline is not retried on every run.
func (s *Store) MarkChecked(t time.Time) error {
	return s.writeAtomic(s.path(checkFile), []byte(t.UTC().Format(time.RFC3339)+"\n"))
}

// SavePending stores a manifest that already passed PreCheck.
func (s *Store) SavePending(manifestRaw []byte) error {
	return s.writeAtomic(s.path(pendingFile), manifestRaw)
}

// ClearPending forgets the pending manifest.
func (s *Store) ClearPending() error {
	err := os.Remove(s.path(pendingFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Pending returns the cached update manifest if it still verifies, is
// unexpired and is newer than the data in use. A stale or invalid one is
// removed and reported as nil.
func (s *Store) Pending() *Manifest {
	raw, err := readCapped(s.path(pendingFile), MaxManifestBytes)
	if err != nil {
		return nil
	}
	m, err := VerifyManifest(raw, s.policy(s.Current(), false))
	if err != nil {
		_ = s.ClearPending()
		return nil
	}
	return m
}
