package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"encrypinv/internal/datasync"
	"encrypinv/internal/selfupdate"
)

const pageDir = "deploy/download-host/public" // the committed part of the site (page, fonts, demo)

// keepSnapshots is how many past deployments stay on the server for rollback.
const keepSnapshots = 5

// ---- the release command ----

func (a *app) release(args []string) error {
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	version := fs.String("version", "", "version to publish, for example 0.6.0 (the tag must be v<version>)")
	summary := fs.String("summary", "", "one line shown to users when the app updates")
	optional := fs.Bool("optional", false, "let users skip the update (default: required)")
	days := fs.Int("valid-days", 90, "days release.json stays valid")
	dry := fs.Bool("dry-run", false, "build and verify only; deploy nothing, change nothing live")
	skipGates := fs.Bool("skip-gates", false, "skip gofmt, vet and tests (recorded in the audit file)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, ok := datasync.ParseToolVersion(*version); !ok || *summary == "" {
		return errors.New("release needs -version (like 0.6.0) and -summary")
	}
	root, err := a.repoRoot()
	if err != nil {
		return err
	}
	a.runVersion, a.runDry = *version, *dry
	a.logf("release %s: start (dry-run=%v)", *version, *dry)
	var commit string
	if err := a.timed("Commit checks (on main, tagged, clean tree, signing key present)", func() (e error) {
		commit, e = a.preflight(root, *version, *dry)
		return
	}); err != nil {
		return a.fail("Commit checks", err)
	}
	if !*dry {
		a.notify(a.cfg.Hook, a.startMessage("Release", *version, commit))
	}
	if err := a.timed("Address and version checks (the apps look here, the version is higher than the live one)", func() error {
		if err := a.checkAddress(); err != nil {
			return err
		}
		return a.checkNewer(*version)
	}); err != nil {
		return a.fail("Address and version checks", err)
	}
	if !*skipGates {
		if err := a.timed("Tests (gofmt, go vet, go test)", func() error { return a.gates(root) }); err != nil {
			return a.fail("Tests", err)
		}
	}
	var staging string
	err = a.timed("Build 6 platforms, sign release.json", func() (e error) {
		staging, e = a.stage(root, func(dir string) error {
			build := filepath.Join(a.cfg.State, "build")
			os.RemoveAll(build)
			argv := []string{"run", "./tools/release", "-version", *version, "-base-url", a.cfg.Base, "-out", build,
				"-key", a.cfg.Key, "-summary", *summary, "-valid-days", fmt.Sprint(*days)}
			if a.cfg.Backup != "" {
				argv = append(argv, "-backup-key", a.cfg.Backup)
			}
			if *optional {
				argv = append(argv, "-optional")
			}
			if err := a.run(root, nil, "go", argv...); err != nil {
				return err
			}
			return copyTree(build, dir)
		})
		return
	})
	if err != nil {
		return a.fail("Build and sign", err)
	}
	if err := a.timed("Verify signatures, file hashes and data, like an app would", func() error { return a.verified(staging, a.verifySite(staging, *version, !*optional)) }); err != nil {
		return a.fail("Verify", err)
	}
	if *dry {
		a.logf("dry run finished: %s is built and verified, nothing was deployed", staging)
		return nil
	}
	return a.ship(root, "release-"+*version, staging, commit, *version, *summary, *skipGates, func() error {
		return a.checkLiveRelease(staging, *version)
	}, func() error {
		return a.updateTest(filepath.Join(a.cfg.State, "site"), *version)
	})
}

// ---- the data command ----

func (a *app) dataRelease(args []string) error {
	fs := flag.NewFlagSet("data", flag.ContinueOnError)
	version := fs.String("version", "", "data version, dotted integers like 2027.1.1")
	summary := fs.String("summary", "", "one line shown to users")
	dry := fs.Bool("dry-run", false, "build and verify only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := datasync.ParseVersion(*version); err != nil || *summary == "" {
		return errors.New("data needs -version (like 2027.1.1) and -summary")
	}
	root, err := a.repoRoot()
	if err != nil {
		return err
	}
	a.runVersion, a.runDry = *version, *dry
	var commit string
	if err := a.timed("Commit checks (on main, clean tree, signing key present)", func() (e error) {
		commit, e = a.preflight(root, "", *dry)
		return
	}); err != nil {
		return a.fail("Commit checks", err)
	}
	if !*dry {
		a.notify(a.cfg.Hook, a.startMessage("Data update", *version, commit))
	}
	var staging string
	err = a.timed("Build and sign the knowledge data", func() (e error) {
		staging, e = a.stage(root, func(dir string) error {
			argv := []string{"run", "./tools/bundle", "build", "-data", "data/knowledge", "-out", filepath.Join(dir, "data"),
				"-version", *version, "-key", a.cfg.Key, "-summary", *summary}
			if a.cfg.Backup != "" {
				argv = append(argv, "-backup-key", a.cfg.Backup)
			}
			if err := a.run(root, nil, "go", argv...); err != nil {
				return err
			}
			return a.pruneData(filepath.Join(dir, "data"))
		})
		return
	})
	if err != nil {
		return a.fail("Build and sign", err)
	}
	if err := a.timed("Verify signatures, file hashes and data, like an app would", func() error { return a.verified(staging, a.verifySite(staging, "", true)) }); err != nil {
		return a.fail("Verify", err)
	}
	if *dry {
		a.logf("dry run finished: %s is built and verified, nothing was deployed", staging)
		return nil
	}
	return a.ship(root, "data-"+*version, staging, commit, *version, *summary, false, func() error {
		return a.checkLiveData(staging, *version)
	}, nil)
}

// pruneData removes bundle files the new manifest no longer names.
func (a *app) pruneData(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	m, err := datasync.VerifyManifest(raw, datasync.Policy{Keys: a.cfg.Keys, Now: time.Now()})
	if err != nil {
		return fmt.Errorf("the new data manifest does not verify: %w", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if n := e.Name(); n != "manifest.json" && n != m.Bundle.Name {
			os.Remove(filepath.Join(dir, n))
		}
	}
	return nil
}

// ---- shared steps ----

// repoRoot checks the program runs from the repository root.
func (a *app) repoRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(wd, "go.mod"))
	if err != nil || !bytes.HasPrefix(b, []byte("module encrypinv")) {
		return "", errors.New("run publish from the repository root (the folder with go.mod)")
	}
	return wd, nil
}

// preflight: a clean tree, and for a release the tag v<version> on this exact commit.
func (a *app) preflight(root, version string, dry bool) (string, error) {
	if a.cfg.Key == "" {
		return "", errors.New("ENCRYP_SIGNING_KEY is not set")
	}
	if _, err := os.Stat(a.cfg.Key); err != nil {
		return "", fmt.Errorf("signing key: %w", err)
	}
	if !dry {
		if err := a.requireOnMain(root); err != nil {
			return "", err
		}
	}
	if st, err := a.out(root, "git", "status", "--porcelain"); err != nil || st != "" {
		if !dry || err != nil {
			return "", fmt.Errorf("the working tree is not clean (commit or stash first):\n%s", st)
		}
		a.logf("warning: the tree is not clean; allowed only for a dry run")
	}
	commit, err := a.out(root, "git", "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	if version != "" {
		// A commit can carry several tags (an older release and this one); the wanted one must be among them.
		tags, _ := a.out(root, "git", "tag", "--points-at", "HEAD")
		if !hasLine(tags, "v"+version) && !dry {
			return "", fmt.Errorf("HEAD is not tagged v%s (tags found: %q)", version, strings.Join(strings.Fields(tags), " "))
		}
	}
	if err := a.gateSource(root); err != nil {
		return "", err
	}
	a.logf("commit %s", commit)
	a.runCommit = commit
	return commit, nil
}

// checkAddress makes sure the app's baked-in address is the address being published to.
func (a *app) checkAddress() error {
	e := a.cfg.Embedded
	if e.AppURL == a.cfg.Base && e.BaseURL == a.cfg.Base+"/data" {
		return nil
	}
	msg := fmt.Sprintf("internal/datasync/config.json says app_url %s and base_url %s, but PUBLISH_BASE_URL is %s: the apps built now would look for updates at a different place", e.AppURL, e.BaseURL, a.cfg.Base)
	if a.cfg.Rehearsal {
		a.logf("warning (rehearsal): %s", msg)
		return nil
	}
	return errors.New(msg)
}

// liveRelease reads and verifies what the public address serves now.
func (a *app) liveRelease() (*selfupdate.Release, []byte, error) {
	f, err := datasync.NewFetcher(a.cfg.Base)
	if err != nil {
		return nil, nil, err
	}
	raw, err := f.Document(a.ctx, "release.json", 0)
	if err != nil {
		return nil, nil, err
	}
	r, err := selfupdate.Verify(raw, a.cfg.Keys, time.Now(), "")
	return r, raw, err
}

// checkNewer refuses a version that is not higher than the one live.
func (a *app) checkNewer(version string) error {
	live, _, err := a.liveRelease()
	if err != nil {
		a.logf("note: no readable release is live yet (%v); treating this as the first publish", err)
		return nil
	}
	cur, _ := datasync.ParseToolVersion(live.Version)
	next, _ := datasync.ParseToolVersion(version)
	if next.Compare(cur) <= 0 {
		return fmt.Errorf("version %s is not higher than the live %s", version, live.Version)
	}
	a.logf("live is %s, publishing %s", live.Version, version)
	return nil
}

// gates are the same checks the project runs before any change.
func (a *app) gates(root string) error {
	b, err := a.out(root, "gofmt", "-l", "internal", "tests", "tools", "main.go", "cmd")
	if err != nil {
		return fmt.Errorf("gofmt: %w", err)
	}
	if b != "" {
		return fmt.Errorf("gofmt: these files are not formatted:\n%s", b)
	}
	if err := a.run(root, nil, "go", "vet", "./..."); err != nil {
		return err
	}
	if err := a.run(root, nil, "go", "test", "./...", "-count=1"); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(root, "_workspace/refactor/protected.sha256")); err == nil {
		return a.run(root, nil, "sha256sum", "-c", "_workspace/refactor/protected.sha256")
	}
	a.logf("note: no protected-file list on this machine, that check was skipped")
	return nil
}

// stage builds a folder holding exactly what will be deployed: the copy that is live now,
// the committed page files, then whatever build adds or replaces.
func (a *app) stage(root string, build func(dir string) error) (string, error) {
	site := filepath.Join(a.cfg.State, "site")
	if _, err := os.Stat(filepath.Join(site, "release.json")); err != nil {
		return "", errors.New("the server has no copy of the live site yet: run `publish adopt -from <folder>` once")
	}
	staging := filepath.Join(a.cfg.State, "staging")
	if err := os.RemoveAll(staging); err != nil {
		return "", err
	}
	if err := copyTree(site, staging); err != nil {
		return "", err
	}
	tracked, err := a.out(root, "git", "ls-files", pageDir)
	if err != nil {
		return "", err
	}
	for _, p := range strings.Split(tracked, "\n") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if err := copyFile(filepath.Join(root, p), filepath.Join(staging, strings.TrimPrefix(p, pageDir+"/"))); err != nil {
			return "", err
		}
	}
	return staging, build(staging)
}

// verifySite checks a whole folder the way a client would. version "" skips the release-version check.
func (a *app) verifySite(dir, version string, required bool) error {
	raw, err := os.ReadFile(filepath.Join(dir, "release.json"))
	if err != nil {
		return err
	}
	rel, err := selfupdate.Verify(raw, a.cfg.Keys, time.Now(), "")
	if err != nil {
		return fmt.Errorf("release.json: %w", err)
	}
	if err := checkCompat(raw); err != nil {
		return err
	}
	if version != "" {
		if rel.Version != version {
			return fmt.Errorf("release.json says version %s, expected %s", rel.Version, version)
		}
		if rel.Required != required {
			return fmt.Errorf("release.json required=%v, expected %v", rel.Required, required)
		}
	}
	sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	for _, as := range rel.Assets {
		b, err := os.ReadFile(filepath.Join(dir, as.Name))
		if err != nil {
			return err
		}
		h := fmt.Sprintf("%x", sha256.Sum256(b))
		if h != as.SHA256 || int64(len(b)) != as.Size {
			return fmt.Errorf("%s does not match release.json", as.Name)
		}
		if !strings.Contains(string(sums), h+"  "+as.Name) {
			return fmt.Errorf("SHA256SUMS does not list %s with the signed hash", as.Name)
		}
	}
	if err := datasync.VerifySums(dir, datasync.ReleaseNamespace, a.cfg.Keys); err != nil {
		return err
	}
	for _, n := range []string{"install.sh", "install.ps1"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte("__BASE_URL__")) || !bytes.Contains(b, []byte(a.cfg.Base)) {
			return fmt.Errorf("%s does not carry the address %s", n, a.cfg.Base)
		}
		if bytes.Contains(b, []byte("__SIGNERS__")) {
			return fmt.Errorf("%s has no signer list (the release tool was run without a signing key)", n)
		}
	}
	if err := a.gateSite(dir); err != nil {
		return err
	}
	mraw, err := os.ReadFile(filepath.Join(dir, "data", "manifest.json"))
	if err != nil {
		return err
	}
	man, err := datasync.VerifyManifest(mraw, datasync.Policy{Keys: a.cfg.Keys, Now: time.Now()})
	if err != nil {
		return fmt.Errorf("data manifest: %w", err)
	}
	bb, err := os.ReadFile(filepath.Join(dir, "data", man.Bundle.Name))
	if err != nil {
		return err
	}
	if h := fmt.Sprintf("%x", sha256.Sum256(bb)); h != man.Bundle.SHA256 || int64(len(bb)) != man.Bundle.Size {
		return errors.New("the data bundle does not match its manifest")
	}
	a.logf("verified: app %s (expires %s), data %s (expires %s)", rel.Version, rel.ExpiresAt.Format("2006-01-02"), man.Version, man.ExpiresAt.Format("2006-01-02"))
	return nil
}

// checkCompat keeps release.json readable by the oldest clients that updated themselves: they reject unknown fields.
func checkCompat(raw []byte) error {
	want := func(what string, have map[string]json.RawMessage, keys ...string) error {
		got := make([]string, 0, len(have))
		for k := range have {
			got = append(got, k)
		}
		sort.Strings(got)
		sort.Strings(keys)
		if strings.Join(got, ",") != strings.Join(keys, ",") {
			return fmt.Errorf("release.json %s fields are [%s], older apps need exactly [%s]", what, strings.Join(got, ","), strings.Join(keys, ","))
		}
		return nil
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}
	if err := want("envelope", env, "format", "payload", "signatures"); err != nil {
		return err
	}
	var b64 string
	if err := json.Unmarshal(env["payload"], &b64); err != nil {
		return err
	}
	pb, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return err
	}
	var pay map[string]json.RawMessage
	if err := json.Unmarshal(pb, &pay); err != nil {
		return err
	}
	if err := want("payload", pay, "assets", "expires_at", "format", "issued_at", "required", "summary", "version"); err != nil {
		return err
	}
	var assets []map[string]json.RawMessage
	if err := json.Unmarshal(pay["assets"], &assets); err != nil {
		return err
	}
	for _, as := range assets {
		if err := want("asset", as, "arch", "name", "os", "sha256", "size"); err != nil {
			return err
		}
	}
	return nil
}

// ---- deploy, live check, rollback ----

// ship deploys staging, proves it is live, and keeps a copy. If the proof fails it puts the last deployment back.
func (a *app) ship(root, label, staging, commit, version, summary string, skippedGates bool, liveCheck, after func() error) error {
	if staging != a.verifiedDir {
		return errors.New("refusing to deploy a folder that has not passed verification")
	}
	dep := a.activeDeployer()
	if a.deployFn == nil {
		if err := dep.check(); err != nil {
			return err
		}
	}
	if err := a.timed("Deploy to "+dep.name(), func() error { return a.deploy(staging) }); err != nil {
		return a.fail("Deploy", err)
	}
	a.deployed = true
	failedStep := "Live check"
	err := a.timed("Live check (live files equal the built ones, every archive downloads)", func() error { return a.waitLive(liveCheck) })
	if err == nil && after != nil {
		failedStep = "Update test"
		err = a.timed("Update test (the previous app updates itself from the live files)", after)
	}
	if err != nil {
		a.logf("%s failed for %s: %v. Putting the last deployment back.", failedStep, label, err)
		if rerr := a.restoreLast(); rerr != nil {
			a.logf("ROLLBACK ALSO FAILED: %v", rerr)
		} else {
			a.rolledBack = true
		}
		return a.fail(failedStep, err)
	}
	site := filepath.Join(a.cfg.State, "site")
	if err := a.timed("Save a copy for rollback and write the audit record", func() error {
		snap := filepath.Join(a.cfg.State, "releases", time.Now().UTC().Format("20060102-150405")+"-"+label)
		if err := os.RemoveAll(site); err != nil {
			return err
		}
		if err := os.Rename(staging, site); err != nil {
			return err
		}
		if err := copyTree(site, snap); err != nil {
			return err
		}
		pruneOldest(filepath.Join(a.cfg.State, "releases"), keepSnapshots)
		a.audit(label, commit, version, summary, skippedGates, site)
		return nil
	}); err != nil {
		return a.fail("Save", err)
	}
	a.notify(a.cfg.Hook, a.successMessage(label, summary, commit))
	a.logf("done: %s is live", label)
	return nil
}

// activeDeployer is the configured deployer; without one (tests) it is Cloudflare Pages.
func (a *app) activeDeployer() deployer {
	if a.deployer != nil {
		return a.deployer
	}
	return pagesDeployer{project: a.cfg.Project}
}

func (a *app) deploy(dir string) error {
	if a.deployFn != nil { // tests
		return a.deployFn(dir)
	}
	return a.activeDeployer().deploy(a, dir)
}

// verified records that dir passed verification; ship deploys no other folder.
func (a *app) verified(dir string, err error) error {
	if err == nil {
		a.verifiedDir = dir
	}
	return err
}

// waitLive retries for up to three minutes while the new files spread.
func (a *app) waitLive(check func() error) error {
	tries, pause := a.tries, a.retry
	if tries == 0 {
		tries, pause = 18, 10*time.Second
	}
	var err error
	for i := 0; i < tries; i++ {
		if err = check(); err == nil {
			return nil
		}
		a.logf("not live yet (%v); trying again in %s", err, pause)
		select {
		case <-a.ctx.Done():
			return a.ctx.Err()
		case <-time.After(pause):
		}
	}
	return err
}

// checkLiveRelease downloads the live files like a client would and compares them with what was built.
func (a *app) checkLiveRelease(dir, version string) error {
	f, err := datasync.NewFetcher(a.cfg.Base)
	if err != nil {
		return err
	}
	for _, n := range []string{"release.json", "SHA256SUMS", "SHA256SUMS.sig", "install.sh", "install.ps1"} {
		if err := a.sameLive(f, dir, n, n); err != nil {
			return err
		}
	}
	r, _, err := a.liveRelease()
	if err != nil {
		return err
	}
	if r.Version != version {
		return fmt.Errorf("live version is %s, expected %s", r.Version, version)
	}
	for _, as := range r.Assets { // every archive, with the size and hash the signed file names
		if _, err := f.File(a.ctx, as.Name, as.Size, as.SHA256, nil); err != nil {
			return fmt.Errorf("archive %s: %w", as.Name, err)
		}
	}
	a.logf("live check: release.json, SHA256SUMS, SHA256SUMS.sig, installers match; all %d archives download with the signed size and hash", len(r.Assets))
	return a.checkLiveData(dir, "")
}

func (a *app) checkLiveData(dir, version string) error {
	f, err := datasync.NewFetcher(a.cfg.Base + "/data")
	if err != nil {
		return err
	}
	if err := a.sameLive(f, filepath.Join(dir, "data"), "manifest.json", "data/manifest.json"); err != nil {
		return err
	}
	raw, err := f.Manifest(a.ctx)
	if err != nil {
		return err
	}
	m, err := datasync.VerifyManifest(raw, datasync.Policy{Keys: a.cfg.Keys, Now: time.Now()})
	if err != nil {
		return fmt.Errorf("live data manifest: %w", err)
	}
	if version != "" && m.Version != version {
		return fmt.Errorf("live data version is %s, expected %s", m.Version, version)
	}
	if _, err := f.Bundle(a.ctx, m.Bundle.Name, m.Bundle.Size); err != nil {
		return fmt.Errorf("live data bundle: %w", err)
	}
	return nil
}

func (a *app) sameLive(f *datasync.Fetcher, dir, name, shown string) error {
	want, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	got, err := f.Document(a.ctx, name, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", shown, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("%s is live but differs from what was built", shown)
	}
	return nil
}

// restoreLast redeploys the newest saved deployment (used when a fresh one fails its live check).
func (a *app) restoreLast() error {
	snaps := snapshots(a.cfg.State)
	if len(snaps) == 0 {
		return errors.New("no saved deployment to restore")
	}
	return a.deploy(snaps[len(snaps)-1])
}

func (a *app) rollback(args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	to := fs.String("to", "", "part of a saved deployment's name, for example release-0.5.0 (default: the one before the newest)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	snaps := snapshots(a.cfg.State)
	var pick string
	switch {
	case *to != "":
		for _, s := range snaps {
			if strings.Contains(filepath.Base(s), *to) {
				pick = s
			}
		}
	case len(snaps) >= 2:
		pick = snaps[len(snaps)-2]
	}
	if pick == "" {
		return fmt.Errorf("no matching saved deployment (have %d)", len(snaps))
	}
	a.logf("rolling back to %s", filepath.Base(pick))
	if err := a.deploy(pick); err != nil {
		return err
	}
	site := filepath.Join(a.cfg.State, "site")
	if err := os.RemoveAll(site); err != nil {
		return err
	}
	if err := copyTree(pick, site); err != nil {
		return err
	}
	a.notify(a.cfg.AlertHook, "## "+symPtr+" Rolled back\n-# "+a.cfg.Base+"\n\n### What happened\n"+symPtr+" The live site is now the saved copy "+filepath.Base(pick)+".\n"+symPtr+" Apps that already updated stay on the newer version.")
	return nil
}

// ---- adopt, status ----

func (a *app) adopt(args []string) error {
	fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
	from := fs.String("from", "", "folder holding the files that are live now")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *from == "" {
		return errors.New("adopt needs -from <folder>")
	}
	if err := a.verifySite(*from, "", true); err != nil {
		return fmt.Errorf("that folder is not a complete signed site: %w", err)
	}
	site := filepath.Join(a.cfg.State, "site")
	if err := os.RemoveAll(site); err != nil {
		return err
	}
	if err := copyTree(*from, site); err != nil {
		return err
	}
	if err := copyTree(site, filepath.Join(a.cfg.State, "releases", time.Now().UTC().Format("20060102-150405")+"-adopted")); err != nil {
		return err
	}
	a.logf("adopted %s as the live site", *from)
	return nil
}

func (a *app) status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	notify := fs.Bool("notify", false, "send warnings and failures to the alerts channel, and ping the heartbeat when all is well")
	warn := fs.Int("warn-days", 14, "warn when a signed file has this many days left")
	summary := fs.Bool("summary", false, "with -notify: also post a short summary of what is live and the last runs to the releases channel")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *notify { // the scheduled check: a server that has published nothing yet has nothing to watch
		if _, err := os.Stat(filepath.Join(a.cfg.State, "site", "release.json")); err != nil {
			fmt.Println("nothing has been published from this server yet; nothing to check")
			a.ping()
			return nil
		}
	}
	var problems []string
	rel, _, err := a.liveRelease()
	switch {
	case err != nil:
		problems = append(problems, "release.json: "+err.Error())
	default:
		d := daysLeft(rel.ExpiresAt, time.Now())
		fmt.Printf("app   %s  required=%v  release.json expires %s (%d days)\n", rel.Version, rel.Required, rel.ExpiresAt.Format("2006-01-02"), d)
		if d <= *warn {
			problems = append(problems, fmt.Sprintf("release.json expires in %d days", d))
		}
	}
	if f, ferr := datasync.NewFetcher(a.cfg.Base + "/data"); ferr == nil {
		if raw, merr := f.Manifest(a.ctx); merr == nil {
			if m, verr := datasync.VerifyManifest(raw, datasync.Policy{Keys: a.cfg.Keys, Now: time.Now()}); verr == nil {
				d := daysLeft(m.ExpiresAt, time.Now())
				fmt.Printf("data  %s  manifest expires %s (%d days)\n", m.Version, m.ExpiresAt.Format("2006-01-02"), d)
				if d <= *warn {
					problems = append(problems, fmt.Sprintf("the data manifest expires in %d days", d))
				}
			} else {
				problems = append(problems, "data manifest: "+verr.Error())
			}
		} else {
			problems = append(problems, "data manifest: "+merr.Error())
		}
	}
	if len(problems) == 0 {
		fmt.Println("all good")
		if *notify {
			a.ping()
			if *summary {
				a.notify(a.cfg.Hook, a.weeklySummary(rel))
			}
		}
		return nil
	}
	msg := "Needs attention at " + a.cfg.Base + ": " + strings.Join(problems, "; ")
	fmt.Println(msg)
	if *notify {
		var d strings.Builder
		d.WriteString("## " + symFail + " Needs attention\n-# " + a.cfg.Base + "\n\n### Problems\n")
		for _, p := range problems {
			d.WriteString(symPtr + " " + p + "\n")
		}
		a.notify(a.cfg.AlertHook, d.String())
	}
	return errors.New(strings.Join(problems, "; "))
}

func daysLeft(exp, now time.Time) int { return int(exp.Sub(now).Hours() / 24) }

// ---- small helpers ----

// fail logs which step failed, tells the alerts channel in detail, and returns the error.
func (a *app) fail(step string, err error) error {
	a.logf("FAILED at %s: %v", step, err)
	a.notify(a.cfg.AlertHook, a.failureMessage(step, err))
	return fmt.Errorf("%s: %w", step, err)
}

func (a *app) alert(format string, args ...any) {
	a.logf(format, args...)
	a.notify(a.cfg.AlertHook, fmt.Sprintf(format, args...))
}

// hasLine reports whether one of the lines of text is exactly want.
func hasLine(text, want string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func short(commit string) string {
	if len(commit) > 10 {
		return commit[:10]
	}
	return commit
}

// audit writes who published what, from which commit, with the hashes of the files that matter.
func (a *app) audit(label, commit, version, summary string, skippedGates bool, site string) {
	rec := map[string]any{"label": label, "version": version, "summary": summary, "commit": commit,
		"time": time.Now().UTC().Format(time.RFC3339), "gates_skipped": skippedGates,
		"actor": os.Getenv("GITHUB_ACTOR"), "run": os.Getenv("GITHUB_RUN_ID"), "files": map[string]string{}}
	for _, n := range []string{"release.json", "SHA256SUMS", "SHA256SUMS.sig", "install.sh", "install.ps1", "data/manifest.json"} {
		if b, err := os.ReadFile(filepath.Join(site, n)); err == nil {
			rec["files"].(map[string]string)[n] = hex.EncodeToString(func() []byte { h := sha256.Sum256(b); return h[:] }())
		}
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	dir := filepath.Join(a.cfg.State, "audit")
	if os.MkdirAll(dir, 0o700) == nil {
		os.WriteFile(filepath.Join(dir, label+".json"), append(b, '\n'), 0o600)
	}
}

// snapshots lists the saved deployments, oldest first (the names start with a time).
func snapshots(state string) []string {
	entries, _ := os.ReadDir(filepath.Join(state, "releases"))
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, filepath.Join(state, "releases", e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// pruneOldest keeps the newest n entries of dir (names sort by time).
func pruneOldest(dir string, n int) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= n {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, old := range names[:len(names)-n] {
		os.RemoveAll(filepath.Join(dir, old))
	}
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		return copyFile(p, filepath.Join(dst, rel))
	})
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o644)
}

// requireOnMain refuses a commit that is not part of the reviewed main branch, so a tag put on a
// feature branch cannot be published. The branch is PUBLISH_MAIN_REF (default origin/main).
func (a *app) requireOnMain(root string) error {
	ref := a.cfg.MainRef
	if ref == "" {
		ref = "origin/main"
	}
	if _, err := a.out(root, "git", "rev-parse", "--verify", "--quiet", ref+"^{commit}"); err != nil {
		return fmt.Errorf("cannot find %s: fetch it first (git fetch origin)", ref)
	}
	cmd := exec.CommandContext(a.ctx, "git", "merge-base", "--is-ancestor", "HEAD", ref)
	cmd.Dir = root
	if cmd.Run() != nil {
		return fmt.Errorf("this commit is not on %s: releases come only from reviewed code on main", ref)
	}
	return nil
}

// weeklySummary is the short message posted once a week: what is live and the last runs.
func (a *app) weeklySummary(rel *selfupdate.Release) string {
	var b strings.Builder
	b.WriteString("## " + symPtr + " Weekly summary\n-# " + a.cfg.Base + "\n\n### State\n")
	if rel != nil {
		fmt.Fprintf(&b, "%s App %s, release.json valid for %d more days.\n", symPtr, rel.Version, daysLeft(rel.ExpiresAt, time.Now()))
	}
	b.WriteString("\n### Last runs\n")
	runs := a.recentRuns(5)
	if len(runs) == 0 {
		b.WriteString("No runs recorded yet.")
	} else {
		var lines []string
		for _, r := range runs {
			lines = append(lines, summaryLine(r))
		}
		b.WriteString(codeBlock(strings.Join(lines, "\n")))
	}
	return b.String()
}
