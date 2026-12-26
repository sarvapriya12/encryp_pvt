// Package selfupdate lets the installed app replace itself with a newer signed
// release. It holds no network code: the download host is reached through
// datasync, the one package allowed to use the network, and the signatures are
// the project's Ed25519 keys (datasync.OpenDocument).
//
// How a release is described, and how it may change later:
//
//   - release.json is a signed document (see datasync.SignDocument) under its
//     own signing context. The client downloads only what the signed payload
//     names, and checks the size and SHA-256 written in it.
//   - The reader is tolerant. Fields it does not know are ignored, and so are
//     archives for platforms it does not know. A newer release may therefore
//     add fields and platforms without breaking clients that exist today.
//   - Format is the one thing that may not change: it stays 1. A change that
//     old clients could not read would strand them, so such a change is never
//     made; clients that fall behind that far update with the installer.
//   - COMPATIBILITY RULE for whoever publishes: every field an old client
//     reads must stay valid for it. Releases after 0.4.0 must keep the archive
//     naming (AssetName), sizes and hashes, and the same signing context.
//     0.4.0 clients are strict about unknown fields; only clients newer than
//     0.4.0 ignore them. Add a new field only once the oldest client that must
//     still update can ignore it.
package selfupdate

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"encrypinv/internal/datasync"
)

// ReleaseFile is the name of the signed release description on the host.
const ReleaseFile = "release.json"

const (
	// signContext separates this kind of document from every other signed file.
	// It must never change: clients in the field verify with it.
	signContext   = "encrypp app release v1\n"
	releaseFormat = 1
)

// DefaultPrograms are installed when a release does not list its own.
var DefaultPrograms = []string{AppProgram, "encrypp-inv"}

// AppProgram is the interactive app itself: every archive must hold it.
const AppProgram = "encrypp"

// Aliases are extra names the app can be started by. Each is a copy of the app
// (not a separate program), written beside it on every update, so both names
// always run the same version.
var Aliases = []string{"encrp"}

// ErrNoAsset means a release has no archive for this platform.
var ErrNoAsset = errors.New("this release has no archive for this platform")

var (
	sumRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	archiveRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(zip|tar\.gz)$`)
	programRE = regexp.MustCompile(`^encrypp[a-z0-9-]{0,24}$`) // this product's programs only
)

// Asset is the archive of one platform.
type Asset struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Release is the payload of release.json.
type Release struct {
	Format    int       `json:"format"`
	Version   string    `json:"version"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Required  bool      `json:"required"` // true: the app asks for the update before it is used
	Summary   string    `json:"summary"`
	Assets    []Asset   `json:"assets"`
	// Programs lists what an archive installs. Absent means DefaultPrograms, so a
	// release can add a program without a change to clients.
	Programs []string `json:"programs,omitempty"`
}

// AssetName is the file name the release tool gives a platform's archive.
func AssetName(goos, goarch string) string {
	ext := "tar.gz"
	if goos == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("encrypp_%s_%s.%s", goos, goarch, ext)
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", datasync.ErrMalformed, fmt.Sprintf(format, a...))
}

// knownPlatform is false for a platform added after this client was built; its
// archive is ignored, not an error.
func knownPlatform(goos, goarch string) bool {
	return (goos == "windows" || goos == "linux" || goos == "darwin") && (goarch == "amd64" || goarch == "arm64")
}

// ProgramList is what the archive installs.
func (r *Release) ProgramList() []string {
	if len(r.Programs) == 0 {
		return DefaultPrograms
	}
	return r.Programs
}

func (r *Release) validate() error {
	if r.Format != releaseFormat {
		return bad("release format %d, this app reads %d (update with the installer)", r.Format, releaseFormat)
	}
	if _, err := datasync.ParseVersion(r.Version); err != nil {
		return bad("version: %v", err)
	}
	if !r.IssuedAt.Before(r.ExpiresAt) {
		return bad("expires_at is not after issued_at")
	}
	if r.ExpiresAt.Sub(r.IssuedAt) > datasync.MaxValidity {
		return bad("a release may not be valid for more than %s", datasync.MaxValidity)
	}
	if err := datasync.CheckText(r.Summary); err != nil {
		return err
	}
	if len(r.Assets) == 0 || len(r.Assets) > maxAssets {
		return bad("a release lists 1 to %d archives, this one has %d", maxAssets, len(r.Assets))
	}
	seen := map[string]bool{}
	for _, a := range r.Assets {
		if !knownPlatform(a.OS, a.Arch) {
			continue
		}
		key := a.OS + "/" + a.Arch
		if seen[key] {
			return bad("two archives for %s", key)
		}
		seen[key] = true
		if !archiveRE.MatchString(a.Name) {
			return bad("archive name %q is not a plain .zip or .tar.gz file name", a.Name)
		}
		if !sumRE.MatchString(a.SHA256) {
			return bad("archive %s: sha256 is not 64 lower-case hex characters", a.Name)
		}
		if a.Size < 1 || a.Size > MaxArchiveBytes {
			return bad("archive %s: size %d outside 1..%d", a.Name, a.Size, int64(MaxArchiveBytes))
		}
	}
	if len(r.Programs) > maxPrograms {
		return bad("a release lists at most %d programs", maxPrograms)
	}
	if len(r.Programs) > 0 {
		has, uniq := false, map[string]bool{}
		for _, p := range r.Programs {
			if !programRE.MatchString(p) || uniq[p] {
				return bad("program name %q is not valid or appears twice", p)
			}
			uniq[p] = true
			has = has || p == AppProgram
		}
		if !has {
			return bad("the program list must include %s", AppProgram)
		}
	}
	return nil
}

// AssetFor returns the archive for a platform.
func (r *Release) AssetFor(goos, goarch string) (Asset, error) {
	for _, a := range r.Assets {
		if a.OS == goos && a.Arch == goarch {
			return a, nil
		}
	}
	return Asset{}, ErrNoAsset
}

// Sign validates r and signs it with every signer.
func Sign(r Release, signers ...datasync.Signer) ([]byte, error) {
	r.Format = releaseFormat
	r.IssuedAt = r.IssuedAt.UTC().Truncate(time.Second)
	r.ExpiresAt = r.ExpiresAt.UTC().Truncate(time.Second)
	if err := r.validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return datasync.SignDocument(signContext, payload, signers...)
}

// Verify checks, in order: envelope syntax, a signature from one of keys,
// payload syntax, issue and expiry time, and that the release is newer than
// current. The same version gives datasync.ErrUpToDate, an older one
// datasync.ErrRollback. Unknown fields and platforms are ignored.
func Verify(raw []byte, keys []ed25519.PublicKey, now time.Time, current string) (*Release, error) {
	payload, err := datasync.OpenDocument(signContext, raw, keys)
	if err != nil {
		return nil, err
	}
	var r Release
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, bad("release: %v", err)
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.IssuedAt.After(now.Add(datasync.ClockSkew)) {
		return nil, fmt.Errorf("%w: issued %s, now %s; check the system clock", datasync.ErrNotYetValid, r.IssuedAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if !now.Before(r.ExpiresAt) {
		return nil, fmt.Errorf("%w: expired %s", datasync.ErrExpired, r.ExpiresAt.UTC().Format(time.RFC3339))
	}
	cur, ok := datasync.ParseToolVersion(current)
	if !ok {
		return &r, nil
	}
	next, _ := datasync.ParseVersion(r.Version)
	switch c := next.Compare(cur); {
	case c < 0:
		return nil, fmt.Errorf("%w: release %s, running %s", datasync.ErrRollback, r.Version, current)
	case c == 0:
		return &r, fmt.Errorf("%w: version %s", datasync.ErrUpToDate, r.Version)
	}
	return &r, nil
}
