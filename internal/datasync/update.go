package datasync

import (
	"context"
	"errors"
	"fmt"
)

// UpdateResult describes what an update or import did.
type UpdateResult struct {
	Manifest  *Manifest // the manifest that was checked; nil if none could be read
	Installed bool      // the new data is now active
	UpToDate  bool      // nothing newer than the data in use
	Previous  string    // version in use before an install
}

// Update asks the server for the manifest, checks it, and (unless checkOnly)
// downloads, verifies and activates the bundle. An expired manifest, a bad
// signature, an older version, a tool that is too old or a bundle that does not
// match the signed hash all fail without changing anything.
func (s *Store) Update(ctx context.Context, f *Fetcher, checkOnly bool) (UpdateResult, error) {
	raw, err := f.Manifest(ctx)
	if err != nil {
		return UpdateResult{}, err
	}
	m, err := s.PreCheck(raw)
	if errors.Is(err, ErrUpToDate) {
		_ = s.ClearPending()
		return UpdateResult{Manifest: m, UpToDate: true}, nil
	}
	if err != nil {
		return UpdateResult{}, err
	}
	if checkOnly {
		if err := s.SavePending(raw); err != nil {
			return UpdateResult{Manifest: m}, fmt.Errorf("saving the notice: %w", err)
		}
		return UpdateResult{Manifest: m}, nil
	}
	bundle, err := f.Bundle(ctx, m.Bundle.Name, m.Bundle.Size)
	if err != nil {
		return UpdateResult{Manifest: m}, err
	}
	return s.Import(raw, bundle)
}

// Import installs a manifest and bundle that were obtained offline. The same
// checks as an online update apply, expiry and rollback included.
func (s *Store) Import(manifestRaw, bundle []byte) (UpdateResult, error) {
	prev := s.Current()
	m, err := s.Install(manifestRaw, bundle)
	if errors.Is(err, ErrUpToDate) {
		return UpdateResult{Manifest: m, UpToDate: true}, nil
	}
	if err != nil {
		return UpdateResult{Manifest: m}, err
	}
	return UpdateResult{Manifest: m, Installed: true, Previous: prev}, nil
}

// VerifyPackage checks a manifest and bundle without installing them: signature,
// schema, tool version, size, hash, layout and full data validation. Expiry and
// version order are not enforced (a file may be checked after it expired); the
// caller can read them from the returned manifest.
func (s *Store) VerifyPackage(manifestRaw, bundle []byte) (*Manifest, error) {
	m, err := VerifyManifest(manifestRaw, s.policy("", true))
	if err != nil {
		return nil, err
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
	return m, nil
}

// InstalledReport is the result of re-checking the data in use.
type InstalledReport struct {
	Source   string
	Version  string
	Manifest *Manifest
	Expired  bool     // the manifest of the cached bundle is past expires_at (data stays in use)
	Problems []string // empty means everything verified
}

// VerifyInstalled re-verifies the data in use, offline. For the baseline it
// validates the embedded data and its lock file. For a cached bundle it
// re-checks the signature, the bundle hash, the layout and the data. A cached
// bundle that fails is reported as a problem even though Load already falls
// back to the baseline.
func (s *Store) VerifyInstalled() InstalledReport {
	var rep InstalledReport
	st, err := s.readState()
	if err != nil {
		rep.Problems = append(rep.Problems, "cache state: "+err.Error())
	} else if st.Active != "" {
		fsys, _, err := s.loadBundle(st.Active)
		if err == nil {
			err = ValidateData(fsys)
		}
		if err != nil {
			rep.Problems = append(rep.Problems, fmt.Sprintf("cached data %s: %v", st.Active, err))
		}
	}
	l := s.Load()
	rep.Source, rep.Version, rep.Manifest = l.Source, l.Version, l.Manifest
	if l.Manifest != nil {
		rep.Expired = !s.opt.Now().Before(l.Manifest.ExpiresAt)
	}
	if l.Source == SourceBaseline {
		if err := ValidateData(l.FS); err != nil {
			rep.Problems = append(rep.Problems, "built-in data: "+err.Error())
		}
	}
	return rep
}
