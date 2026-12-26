package selfupdate

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"encrypinv/internal/datasync"
)

// Environment variables. EnvNoUpdate switches the start-up check off (offline
// machines, organisations that roll updates out themselves). EnvURL points the
// app at another host or channel (a mirror, a beta); the signature still
// decides what is accepted.
const (
	EnvNoUpdate = "ENCRYP_NO_UPDATE_CHECK"
	EnvURL      = "ENCRYP_APP_URL"
)

// Updater asks the download host whether a newer app exists and, when told to,
// replaces the installed programs with the signed release.
type Updater struct {
	Fetcher      *datasync.Fetcher
	Keys         []ed25519.PublicKey
	Now          func() time.Time
	Current      string // the running version
	GOOS, GOARCH string
	Exe          string // the running program; empty means this process's own file
}

// New returns nil, nil when updating is off: EnvNoUpdate is set, the running
// build has no release version (a development build), or the build carries no
// host or key to check against.
func New(getenv func(string) string, current string) (*Updater, error) {
	if strings.TrimSpace(getenv(EnvNoUpdate)) != "" {
		return nil, nil
	}
	if _, ok := datasync.ParseToolVersion(current); !ok {
		return nil, nil
	}
	cfg, err := datasync.LoadConfig(getenv)
	if err != nil {
		return nil, err
	}
	keys, err := cfg.Keys()
	if err != nil {
		return nil, err
	}
	url := cfg.AppURL
	if v := strings.TrimSpace(getenv(EnvURL)); v != "" {
		url = v
	}
	if url == "" || len(keys) == 0 {
		return nil, nil
	}
	f, err := datasync.NewFetcher(url)
	if err != nil {
		return nil, err
	}
	return &Updater{Fetcher: f, Keys: keys, Now: time.Now, Current: current, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}, nil
}

// Check returns the newer release, or nil when this one is current. An error
// means it could not tell (offline, bad signature, expired file); callers that
// run at start-up ignore it.
func (u *Updater) Check(ctx context.Context) (*Release, error) {
	raw, err := u.Fetcher.Document(ctx, ReleaseFile, datasync.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	rel, err := Verify(raw, u.Keys, u.Now(), u.Current)
	switch {
	case errors.Is(err, datasync.ErrUpToDate), errors.Is(err, datasync.ErrRollback):
		return nil, nil
	case err != nil:
		return nil, err
	}
	if _, err := rel.AssetFor(u.GOOS, u.GOARCH); err != nil {
		return nil, fmt.Errorf("release %s: %w (%s/%s)", rel.Version, err, u.GOOS, u.GOARCH)
	}
	return rel, nil
}

// Executable is the file that will be replaced.
func (u *Updater) Executable() (string, error) {
	exe := u.Exe
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return "", err
		}
	}
	return filepath.EvalSymlinks(exe)
}

// Apply downloads the release for this platform, checks it against the signed
// hash and size, and replaces the running app and the other programs the
// release lists, beside it. progress reports bytes downloaded of the total.
func (u *Updater) Apply(ctx context.Context, rel *Release, progress func(done, total int64)) error {
	asset, err := rel.AssetFor(u.GOOS, u.GOARCH)
	if err != nil {
		return err
	}
	exe, err := u.Executable()
	if err != nil {
		return fmt.Errorf("cannot find the running program: %w", err)
	}
	data, err := u.Fetcher.File(ctx, asset.Name, asset.Size, asset.SHA256, progress)
	if err != nil {
		return err
	}
	files, err := ExtractApp(data, asset.Name, rel.ProgramList())
	if err != nil {
		return fmt.Errorf("%w: %v", datasync.ErrDownload, err)
	}
	swaps := planSwaps(exe, rel.ProgramList(), files)
	if err := ctx.Err(); err != nil {
		return err
	}
	return ReplaceExecutables(swaps)
}

// CleanLeftovers removes what an earlier update left beside the running app:
// the .old and .new files of this product's programs. Safe to call at every start.
func (u *Updater) CleanLeftovers() {
	exe, err := u.Executable()
	if err != nil {
		return
	}
	CleanOld(exe)
	for _, pat := range []string{"encrypp*.old", "encrypp*.new", "encrp*.old", "encrp*.new"} {
		found, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), pat))
		for _, f := range found {
			os.Remove(f)
		}
	}
}

// planSwaps lists every file an update writes: each program of the release, a
// copy of the app under each alias name (unless the user made it a link), and
// the running file itself when it was started under some other name.
func planSwaps(exe string, programs []string, files map[string][]byte) []Swap {
	dir, ext := filepath.Dir(exe), filepath.Ext(exe)
	app := files[AppProgram]
	var swaps []Swap
	add := func(path string, data []byte) {
		for _, s := range swaps {
			if strings.EqualFold(s.Path, path) {
				return
			}
			a, e1 := os.Stat(s.Path)
			b, e2 := os.Stat(path)
			if e1 == nil && e2 == nil && os.SameFile(a, b) {
				return
			}
		}
		swaps = append(swaps, Swap{Path: path, Data: data})
	}
	add(filepath.Join(dir, AppProgram+ext), app)
	for _, p := range programs {
		if b, ok := files[p]; ok && p != AppProgram {
			add(filepath.Join(dir, p+ext), b)
		}
	}
	for _, a := range Aliases {
		path := filepath.Join(dir, a+ext)
		if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		add(path, app)
	}
	add(exe, app)
	return swaps
}

// EnsureAliases makes the short names (Aliases) beside the app when they are
// missing, as copies of the app. An update made by an older app only replaces
// the programs it knows, so the first start of the new version fills the gap.
// It does nothing for a development build, for a program that is not the app
// (a renamed file), or for a name that already exists (a copy, or a link the
// user made).
func EnsureAliases(exe, current string) {
	if _, ok := datasync.ParseToolVersion(current); !ok || exe == "" {
		return
	}
	base := strings.TrimSuffix(filepath.Base(exe), filepath.Ext(exe))
	if !strings.EqualFold(base, AppProgram) {
		return
	}
	dir, ext := filepath.Dir(exe), filepath.Ext(exe)
	var data []byte
	for _, a := range Aliases {
		path := filepath.Join(dir, a+ext)
		if _, err := os.Lstat(path); err == nil {
			continue
		}
		if data == nil {
			b, err := os.ReadFile(exe)
			if err != nil {
				return
			}
			data = b
		}
		tmp := path + ".new"
		if err := os.WriteFile(tmp, data, 0o755); err != nil {
			os.Remove(tmp)
			return
		}
		if err := os.Rename(tmp, path); err != nil {
			os.Remove(tmp)
		}
	}
}
