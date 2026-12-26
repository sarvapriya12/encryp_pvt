package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"encrypinv/internal/datasync"
	"encrypinv/internal/selfupdate"
)

// firstUpdater is the oldest app version that can update itself.
const firstUpdater = "0.4.0"

// signingKeyIsEmbedded says whether the key about to sign is one the apps trust.
// A rehearsal with throwaway keys signs files no installed app would accept, so the update test cannot run.
func (a *app) signingKeyIsEmbedded() bool {
	raw, err := os.ReadFile(a.cfg.Key)
	if err != nil {
		return false
	}
	key, err := datasync.ParsePrivateKey(raw)
	if err != nil {
		return false
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return false
	}
	emb, err := a.cfg.Embedded.Keys()
	if err != nil {
		return false
	}
	for _, k := range emb {
		if k.Equal(pub) {
			return true
		}
	}
	return false
}

// updateTest is the proof that matters most: it takes the app that is live now (the copy the server
// kept before this release), runs its own `--update` against the new live files, and checks both
// programs report the new version. It uses an empty home folder, so nothing on the server changes.
func (a *app) updateTest(prevSite, version string) error {
	skip := func(why string) error {
		a.logf("update test skipped: %s", why)
		a.markSkipped(why)
		return nil
	}
	if !a.signingKeyIsEmbedded() {
		return skip("the signing key is not one the apps trust (a rehearsal with throwaway keys)")
	}
	raw, err := os.ReadFile(filepath.Join(prevSite, "release.json"))
	if err != nil {
		return skip("no previous release on this server")
	}
	prev, err := selfupdate.Verify(raw, a.cfg.Keys, time.Now(), "")
	if err != nil {
		return skip("the previous release.json no longer verifies (" + err.Error() + ")")
	}
	pv, _ := datasync.ParseToolVersion(prev.Version)
	if min, _ := datasync.ParseToolVersion(firstUpdater); pv.Compare(min) < 0 {
		return skip("the previous version " + prev.Version + " cannot update itself")
	}
	as, err := prev.AssetFor(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return skip("the previous release has no archive for " + runtime.GOOS + "/" + runtime.GOARCH)
	}
	archive, err := os.ReadFile(filepath.Join(prevSite, as.Name))
	if err != nil {
		return skip("the previous archive is not on this server")
	}
	files, err := selfupdate.ExtractApp(archive, as.Name, prev.ProgramList())
	if err != nil {
		return fmt.Errorf("update test: the previous archive does not unpack: %w", err)
	}
	dir, err := os.MkdirTemp("", "encrypp-update-test")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	exe := func(name string) string {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		return filepath.Join(dir, name)
	}
	for name, b := range files {
		if err := os.WriteFile(exe(name), b, 0o755); err != nil {
			return err
		}
	}
	home := filepath.Join(dir, "home")
	env := []string{"ENCRYP_APP_URL=" + a.cfg.Base, "HOME=" + home, "USERPROFILE=" + home, "APPDATA=" + home, "LOCALAPPDATA=" + home,
		"XDG_CONFIG_HOME=" + home, "XDG_CACHE_HOME=" + home, "XDG_DATA_HOME=" + home}
	a.logf("update test: running the live %s app's own --update against %s", prev.Version, a.cfg.Base)
	if out, err := a.runIn(dir, env, exe("encrypp"), "--update"); err != nil {
		return fmt.Errorf("update test: the live %s app could not update itself: %w\n%s", prev.Version, err, out)
	}
	for _, name := range prev.ProgramList() {
		out, err := a.runIn(dir, env, exe(name), "version")
		if err != nil {
			// the app itself has no `version` command; ask it the way it answers
			out, err = a.runIn(dir, env, exe(name), "--version")
		}
		if err != nil || !strings.Contains(out, version) {
			return fmt.Errorf("update test: %s reports %q after the update, expected %s", name, strings.TrimSpace(out), version)
		}
	}
	a.logf("update test: %s updated itself to %s, both programs report the new version", prev.Version, version)
	return nil
}

// runIn runs a program with a clean update setting and returns what it printed.
func (a *app) runIn(dir string, extra []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(a.ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, selfupdate.EnvNoUpdate+"=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, extra...)
	b, err := cmd.CombinedOutput()
	return string(b), err
}
