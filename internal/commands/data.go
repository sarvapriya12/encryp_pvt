package commands

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"encrypinv/data"
	"encrypinv/internal/datasync"
	"encrypinv/internal/utils"
)

const dataUsage = `Usage: encrypp-inv data <subcommand> [flags]

The knowledge data ships inside the binary (the baseline) and can be replaced
by a newer signed bundle. Nothing is ever downloaded or applied automatically.

  status                 which data is in use, its version and expiry, the update-check setting
  update                 download, verify and activate the newest signed data
  import <bundle>        install a bundle and manifest obtained offline
  verify [<bundle>]      re-check the data in use, or check a downloaded pair without installing it
  rollback               switch between the active and the previous version (empty side = built-in data)
  notice [on|off]        show or change the once-a-day update notice

Flags:
  --json                 status: print JSON
  --check                update: only check and report, install nothing
  --url <base>           update: base URL of the data host (default: the one built into this binary)
  --manifest <file>      import, verify: the signed manifest (default: manifest.json next to the bundle)

Global flag (before or after the command): --offline makes no network request at all;
update is refused, the update notice is off, and everything else works from the data on disk.
The environment variable ENCRYP_OFFLINE does the same.

Update notice: at most once a day, in the background, on a terminal only, never in CI.
It is switched off by ENCRYP_NO_UPDATE_CHECK, NO_UPDATE_NOTIFIER, DO_NOT_TRACK or "data notice off".

Exit codes: 0 ok, 1 verify found a problem, 2 usage error, 3 a download or an update check failed.`

// Environment variables that move the cache and the settings file (tests, portable installs).
const (
	envCacheDir  = "ENCRYP_CACHE_DIR"
	envConfigDir = "ENCRYP_CONFIG_DIR"
	appDirName   = "encrypp-inv"
)

// maxImportFile bounds a file read for import and verify.
const maxImportFile = datasync.MaxBundleBytes

// ApplyGlobalFlags removes the global --offline and --no-color flags from args
// (wherever they stand before a "--") and, when given, returns an Env whose
// Getenv reports ENCRYP_OFFLINE=1 / NO_COLOR=1. The caller's Env is not modified.
func ApplyGlobalFlags(env *Env, args []string) (*Env, []string) {
	var rest []string
	offline := false
	noColor := false
	for i, a := range args {
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch a {
		case "--offline", "-offline", "--offline=true":
			offline = true
			continue
		case "--offline=false", "-offline=false":
			continue
		case "--no-color", "-no-color", "--no-color=true":
			noColor = true
			continue
		case "--no-color=false", "-no-color=false":
			continue
		}
		rest = append(rest, a)
	}
	if !offline && !noColor {
		return env, rest
	}
	e := *env
	inner := env.Getenv
	e.Getenv = func(k string) string {
		if offline && k == datasync.EnvOffline {
			return "1"
		}
		if noColor && k == "NO_COLOR" {
			return "1"
		}
		if inner == nil {
			return ""
		}
		return inner(k)
	}
	return &e, rest
}

func isOffline(env *Env) bool { return env.Getenv != nil && env.Getenv(datasync.EnvOffline) != "" }

func getenv(env *Env, k string) string {
	if env.Getenv == nil {
		return ""
	}
	return env.Getenv(k)
}

// dataPaths resolves the cache directory and the settings file.
func dataPaths(env *Env) (cacheDir, settingsFile string, err error) {
	cacheBase := getenv(env, envCacheDir)
	if cacheBase == "" {
		d, e := os.UserCacheDir()
		if e != nil {
			return "", "", fmt.Errorf("no cache directory: %w", e)
		}
		cacheBase = filepath.Join(d, appDirName)
	}
	cfgBase := getenv(env, envConfigDir)
	if cfgBase == "" {
		if d, e := os.UserConfigDir(); e == nil {
			cfgBase = filepath.Join(d, appDirName)
		} else {
			cfgBase = cacheBase // no config directory: keep the setting next to the cache
		}
	}
	return filepath.Join(cacheBase, "data"), filepath.Join(cfgBase, "data.json"), nil
}

// openDataStore builds the store for this process.
func openDataStore(env *Env) (*datasync.Store, datasync.Config, string, error) {
	cfg, err := datasync.LoadConfig(env.Getenv)
	if err != nil {
		return nil, cfg, "", err
	}
	keys, err := cfg.Keys()
	if err != nil {
		return nil, cfg, "", err
	}
	dir, settings, err := dataPaths(env)
	if err != nil {
		return nil, cfg, "", err
	}
	st := datasync.NewStore(datasync.Options{
		Dir: dir, Baseline: data.Knowledge(), BaselineVersion: cfg.BaselineVersion,
		Keys: keys, ToolVersion: env.Version,
	})
	return st, cfg, settings, nil
}

// ActiveKnowledge returns the knowledge data a command should use: the newest
// verified bundle in the cache, else the baseline built into the binary. It
// works with no network and no cache. A damaged cache is reported on stderr
// and ignored. Commands that read the knowledge base call this instead of
// data.Knowledge().
func ActiveKnowledge(env *Env) fs.FS {
	st, _, _, err := openDataStore(env)
	if err != nil {
		return data.Knowledge()
	}
	l := st.Load()
	if l.Problem != "" {
		fmt.Fprintf(env.Stderr, "warning: %s\n", l.Problem)
	}
	return l.FS
}

// StartUpdateNotice starts the once-a-day background check for one command
// and returns the function that prints the notice (or interactive choice prompt
// when stdin and stderr are terminals) when the command is done.
// It does nothing for the data command itself, version and feedback, and
// nothing when the notice is disabled (offline, opt-out variable, CI, not a
// terminal, user setting, no signing keys embedded). It never blocks the
// command: the check runs in a goroutine and the wait at the end is at most
// what is left of a 2 second budget.
func StartUpdateNotice(ctx context.Context, env *Env, command string) (finish func()) {
	noop := func() {}
	switch command {
	case "data", "version", "feedback", "unresolved":
		return noop
	}
	if !env.IsTTY || env.Stderr == nil {
		return noop
	}
	st, cfg, settingsFile, err := openDataStore(env)
	if err != nil {
		return noop
	}
	settings, _ := datasync.LoadSettings(settingsFile)
	n := &datasync.Notifier{
		Store: st, Getenv: env.Getenv, IsTTY: env.IsTTY, SettingEnabled: settings.UpdateCheckEnabled(), Settings: settings,
	}
	var fetcher *datasync.Fetcher
	if keys, _ := cfg.Keys(); len(keys) > 0 {
		if f, err := datasync.NewFetcher(cfg.BaseURL); err == nil {
			n.Fetcher = f
			fetcher = f
		}
	}
	job := n.Start(ctx)
	if job == nil {
		return noop
	}
	return func() {
		if ctx.Err() != nil {
			job.Cancel()
			return
		}
		if canPromptUpdate(env) {
			job.Wait()
			_, _ = datasync.RunChoice(ctx, datasync.PromptOptions{
				Store:        st,
				Fetcher:      fetcher,
				Settings:     settings,
				SettingsPath: settingsFile,
				In:           env.Stdin,
				Err:          env.Stderr,
			})
			return
		}
		job.Finish(env.Stderr)
	}
}

func canPromptUpdate(env *Env) bool {
	if env == nil || !env.IsTTY || env.Stdin == nil || env.Stderr == nil {
		return false
	}
	stdinTTY := env.StdinTTY
	if !stdinTTY {
		if f, ok := env.Stdin.(*os.File); ok {
			stdinTTY = utils.IsTerminal(f)
		}
	}
	stderrTTY := env.StderrTTY
	if !stderrTTY {
		if f, ok := env.Stderr.(*os.File); ok {
			stderrTTY = utils.IsTerminal(f)
		}
	}
	return stdinTTY && stderrTTY
}

func writesMachineStdout(command string, args []string) bool {
	asJSON := false
	formatVal := ""
	hasOutput := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		switch {
		case a == "--json" || a == "-json" || a == "--json=true" || a == "-json=true":
			asJSON = true
		case a == "--json=false" || a == "-json=false":
			asJSON = false
		case command == "scan" && (a == "--format" || a == "-format") && i+1 < len(args):
			i++
			formatVal = args[i]
		case command == "scan" && (strings.HasPrefix(a, "--format=") || strings.HasPrefix(a, "-format=")):
			_, formatVal, _ = strings.Cut(a, "=")
		case command == "scan" && (a == "--output" || a == "-output") && i+1 < len(args):
			i++
			hasOutput = args[i] != ""
		case command == "scan" && (strings.HasPrefix(a, "--output=") || strings.HasPrefix(a, "-output=")):
			_, v, _ := strings.Cut(a, "=")
			hasOutput = v != ""
		}
	}
	if asJSON {
		return true
	}
	if command == "scan" && !hasOutput {
		switch formatVal {
		case "json", "sarif", "cbom":
			return true
		}
	}
	return false
}

func dataCommand() Command {
	return Command{
		Name: "data", Summary: "manage the signed knowledge data (status, update, import, verify)", Usage: dataUsage,
		Run: func(ctx context.Context, env *Env, args []string) error {
			fl := flag.NewFlagSet("data", flag.ContinueOnError)
			asJSON := fl.Bool("json", false, "print JSON")
			checkOnly := fl.Bool("check", false, "only check for an update")
			urlFlag := fl.String("url", "", "base URL of the data host")
			manifestFlag := fl.String("manifest", "", "signed manifest file")
			pos, err := parse(fl, args, dataUsage, env.Stdout)
			if err != nil {
				return err
			}
			if len(pos) == 0 {
				return usageErrorf("data needs a subcommand: status, update, import, verify, rollback or notice")
			}
			st, cfg, settingsFile, err := openDataStore(env)
			if err != nil {
				return err
			}
			switch pos[0] {
			case "status":
				if len(pos) != 1 {
					return usageErrorf("usage: encrypp-inv data status [--json]")
				}
				return dataStatus(env, st, cfg, settingsFile, *asJSON)
			case "update":
				if len(pos) != 1 {
					return usageErrorf("usage: encrypp-inv data update [--check] [--url <base>]")
				}
				return dataUpdate(ctx, env, st, cfg, settingsFile, *urlFlag, *checkOnly)
			case "import":
				if len(pos) != 2 {
					return usageErrorf("usage: encrypp-inv data import <bundle-file> [--manifest <file>]")
				}
				return dataImport(env, st, settingsFile, pos[1], *manifestFlag)
			case "verify":
				if len(pos) > 2 {
					return usageErrorf("usage: encrypp-inv data verify [<bundle-file>] [--manifest <file>]")
				}
				if len(pos) == 2 {
					return dataVerifyFiles(env, st, pos[1], *manifestFlag)
				}
				return dataVerifyInstalled(env, st)
			case "rollback":
				if len(pos) != 1 {
					return usageErrorf("usage: encrypp-inv data rollback")
				}
				to, err := st.Rollback()
				if err != nil {
					return err
				}
				fmt.Fprintf(env.Stdout, "now using: %s\n", to)
				return nil
			case "notice":
				return dataNotice(env, settingsFile, pos[1:])
			default:
				return usageErrorf("unknown data subcommand %q (want status, update, import, verify, rollback or notice)", pos[0])
			}
		},
	}
}

type pendingJSON struct {
	Version  string `json:"version"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

type statusJSON struct {
	Source            string       `json:"source"`
	Version           string       `json:"version"`
	BaselineVersion   string       `json:"baseline_version"`
	Previous          string       `json:"previous,omitempty"`
	IssuedAt          string       `json:"issued_at,omitempty"`
	ExpiresAt         string       `json:"expires_at,omitempty"`
	Expired           bool         `json:"expired,omitempty"`
	Note              string       `json:"note,omitempty"`
	Problem           string       `json:"problem,omitempty"`
	UpdateCheck       string       `json:"update_check"`
	LastCheck         string       `json:"last_check,omitempty"`
	SkippedVersion    string       `json:"skipped_version,omitempty"`
	SnoozedUntil      string       `json:"snoozed_until,omitempty"`
	SnoozedForVersion string       `json:"snoozed_for_version,omitempty"`
	UpdateAvailable   *pendingJSON `json:"update_available,omitempty"`
	SigningKeys       int          `json:"signing_keys"`
	ExtraKeys         int          `json:"extra_keys_from_environment,omitempty"`
	BaseURL           string       `json:"base_url"`
	CacheDir          string       `json:"cache_dir"`
}

func dataStatus(env *Env, st *datasync.Store, cfg datasync.Config, settingsFile string, asJSON bool) error {
	l := st.Load()
	keys, _ := cfg.Keys()
	settings, serr := datasync.LoadSettings(settingsFile)
	if serr != nil {
		settings = datasync.Settings{}
	}
	out := statusJSON{
		Source: l.Source, Version: l.Version, BaselineVersion: cfg.BaselineVersion,
		Note: l.Note, Problem: l.Problem, SigningKeys: len(keys), ExtraKeys: len(cfg.ExtraKeys), BaseURL: cfg.BaseURL, CacheDir: st.Dir(),
	}
	_, prev := st.Versions()
	out.Previous = prev
	if l.Manifest != nil {
		out.IssuedAt = l.Manifest.IssuedAt.UTC().Format(time.RFC3339)
		out.ExpiresAt = l.Manifest.ExpiresAt.UTC().Format(time.RFC3339)
		out.Expired = !time.Now().Before(l.Manifest.ExpiresAt)
	}
	switch reason := datasync.NoticeDisabledReason(env.Getenv, true, settings.UpdateCheckEnabled()); {
	case reason != "":
		out.UpdateCheck = "disabled: " + reason
	case len(keys) == 0:
		out.UpdateCheck = "disabled: no signing keys are embedded in this build yet"
	default:
		out.UpdateCheck = "enabled (once a day, terminal only, never in CI)"
	}
	if t, ok := st.LastCheck(); ok {
		out.LastCheck = t.UTC().Format(time.RFC3339)
	}
	if settings.SkippedVersion != "" {
		out.SkippedVersion = settings.SkippedVersion
	}
	if settings.SnoozedUntil != nil && time.Now().Before(*settings.SnoozedUntil) {
		out.SnoozedUntil = settings.SnoozedUntil.UTC().Format(time.RFC3339)
		out.SnoozedForVersion = settings.SnoozedForVersion
	}
	if m := st.Pending(); m != nil {
		out.UpdateAvailable = &pendingJSON{Version: m.Version, Severity: m.Severity, Summary: m.Summary}
	}
	if asJSON {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	w := env.Stdout
	fmt.Fprintf(w, "data in use:     %s %s\n", out.Source, out.Version)
	fmt.Fprintf(w, "baseline:        %s (built into this binary)\n", out.BaselineVersion)
	if out.Previous != "" {
		fmt.Fprintf(w, "previous:        %s (kept for `data rollback`)\n", out.Previous)
	}
	if out.ExpiresAt != "" {
		exp := ""
		if out.Expired {
			exp = " (expired: updates are blocked until a newer signed manifest is fetched; this data stays in use)"
		}
		fmt.Fprintf(w, "issued/expires:  %s / %s%s\n", out.IssuedAt, out.ExpiresAt, exp)
	}
	if out.Note != "" {
		fmt.Fprintf(w, "note:            %s\n", out.Note)
	}
	if out.Problem != "" {
		fmt.Fprintf(w, "problem:         %s\n", out.Problem)
	}
	fmt.Fprintf(w, "update check:    %s\n", out.UpdateCheck)
	if out.LastCheck != "" {
		fmt.Fprintf(w, "last check:      %s\n", out.LastCheck)
	} else {
		fmt.Fprintf(w, "last check:      never\n")
	}
	if out.UpdateAvailable != nil {
		fmt.Fprintf(w, "update available: %s (%s) %s\n", out.UpdateAvailable.Version, out.UpdateAvailable.Severity, out.UpdateAvailable.Summary)
	}
	if out.SkippedVersion != "" {
		fmt.Fprintf(w, "skipped version: %s\n", out.SkippedVersion)
	}
	if out.SnoozedUntil != "" {
		fmt.Fprintf(w, "snoozed until:   %s (for %s)\n", out.SnoozedUntil, out.SnoozedForVersion)
	}
	if out.SigningKeys == 0 {
		fmt.Fprintf(w, "signing keys:    none embedded yet (placeholder build); updates are disabled, import is disabled\n")
	}
	if out.ExtraKeys > 0 {
		fmt.Fprintf(w, "extra trust:     %d public key(s) from %s are trusted in addition to the embedded keys\n", out.ExtraKeys, datasync.EnvExtraKeys)
	}
	fmt.Fprintf(w, "data host:       %s\n", out.BaseURL)
	fmt.Fprintf(w, "cache:           %s\n", out.CacheDir)
	return nil
}

func dataUpdate(ctx context.Context, env *Env, st *datasync.Store, cfg datasync.Config, settingsFile, urlFlag string, checkOnly bool) error {
	if isOffline(env) {
		return usageErrorf("offline mode: no network request is made. Use `encrypp-inv data import <bundle>` with a bundle obtained elsewhere")
	}
	keys, _ := cfg.Keys()
	if len(keys) == 0 {
		return errors.New("this build has no signing keys embedded yet (placeholder configuration), so signed updates are disabled; see docs/DISTRIBUTION.md")
	}
	base := cfg.BaseURL
	if urlFlag != "" {
		base = urlFlag
	}
	f, err := datasync.NewFetcher(base)
	if err != nil {
		return usageErrorf("%v", err)
	}
	res, err := st.Update(ctx, f, checkOnly)
	if err != nil {
		return fmt.Errorf("update failed, nothing was changed: %w", err)
	}
	switch {
	case res.UpToDate:
		fmt.Fprintf(env.Stdout, "up to date: %s\n", res.Manifest.Version)
	case res.Installed:
		clearChoiceSettings(settingsFile, res.Manifest.Version)
		fmt.Fprintf(env.Stdout, "installed %s (was %s); `encrypp-inv data rollback` returns to the previous data\n", res.Manifest.Version, res.Previous)
		if res.Manifest.Summary != "" {
			fmt.Fprintf(env.Stdout, "%s\n", res.Manifest.Summary)
		}
	default:
		fmt.Fprintf(env.Stdout, "update available: %s (%s). Run `encrypp-inv data update` to install it.\n", res.Manifest.Version, res.Manifest.Severity)
		if res.Manifest.Summary != "" {
			fmt.Fprintf(env.Stdout, "%s\n", res.Manifest.Summary)
		}
	}
	return nil
}

// readPackage reads the bundle and its manifest from disk, with size limits.
func readPackage(bundlePath, manifestPath string) (manifest, bundle []byte, err error) {
	if manifestPath == "" {
		manifestPath = filepath.Join(filepath.Dir(bundlePath), datasync.ManifestFile)
	}
	manifest, err = readLimited(manifestPath, datasync.MaxManifestBytes)
	if err != nil {
		return nil, nil, err
	}
	bundle, err = readLimited(bundlePath, maxImportFile)
	if err != nil {
		return nil, nil, err
	}
	return manifest, bundle, nil
}

func readLimited(path string, limit int64) ([]byte, error) {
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
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return b, nil
}

func dataImport(env *Env, st *datasync.Store, settingsFile, bundlePath, manifestPath string) error {
	m, b, err := readPackage(bundlePath, manifestPath)
	if err != nil {
		return err
	}
	res, err := st.Import(m, b)
	if err != nil {
		return fmt.Errorf("import rejected, nothing was changed: %w", err)
	}
	if res.UpToDate {
		fmt.Fprintf(env.Stdout, "already using %s\n", res.Manifest.Version)
		return nil
	}
	clearChoiceSettings(settingsFile, res.Manifest.Version)
	fmt.Fprintf(env.Stdout, "installed %s (was %s); `encrypp-inv data rollback` returns to the previous data\n", res.Manifest.Version, res.Previous)
	return nil
}

func clearChoiceSettings(settingsFile, version string) {
	if settingsFile == "" {
		return
	}
	s, err := datasync.LoadSettings(settingsFile)
	if err != nil {
		return
	}
	if s.SkippedVersion == "" && s.SnoozedUntil == nil && s.SnoozedForVersion == "" {
		return
	}
	next := datasync.ClearChoiceForVersion(s, version)
	if next.SkippedVersion != s.SkippedVersion || next.SnoozedForVersion != s.SnoozedForVersion || (next.SnoozedUntil == nil) != (s.SnoozedUntil == nil) {
		_ = datasync.SaveSettings(settingsFile, next)
	}
}

func dataVerifyFiles(env *Env, st *datasync.Store, bundlePath, manifestPath string) error {
	m, b, err := readPackage(bundlePath, manifestPath)
	if err != nil {
		return err
	}
	mf, err := st.VerifyPackage(m, b)
	if err != nil {
		return &FindingsError{Msg: "verify failed: " + err.Error()}
	}
	fmt.Fprintf(env.Stdout, "ok: %s, signature, size, SHA-256, layout and data validated (nothing installed)\n", mf.Version)
	if !time.Now().Before(mf.ExpiresAt) {
		fmt.Fprintf(env.Stdout, "note: this manifest expired %s; it can no longer be installed\n", mf.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func dataVerifyInstalled(env *Env, st *datasync.Store) error {
	rep := st.VerifyInstalled()
	if len(rep.Problems) > 0 {
		return &FindingsError{Msg: "verify failed:\n  " + strings.Join(rep.Problems, "\n  ")}
	}
	fmt.Fprintf(env.Stdout, "ok: %s %s verified offline\n", rep.Source, rep.Version)
	if rep.Expired {
		fmt.Fprintln(env.Stdout, "note: its manifest has expired; the data stays in use, but updates need a fresh signed manifest")
	}
	return nil
}

func dataNotice(env *Env, settingsFile string, args []string) error {
	settings, err := datasync.LoadSettings(settingsFile)
	if err != nil {
		return err
	}
	switch len(args) {
	case 0:
	case 1:
		switch args[0] {
		case "on", "off":
			on := args[0] == "on"
			settings.UpdateCheck = &on
			if err := datasync.SaveSettings(settingsFile, settings); err != nil {
				return err
			}
		default:
			return usageErrorf("usage: encrypp-inv data notice [on|off]")
		}
	default:
		return usageErrorf("usage: encrypp-inv data notice [on|off]")
	}
	state := "on"
	if !settings.UpdateCheckEnabled() {
		state = "off"
	}
	fmt.Fprintf(env.Stdout, "update notice: %s\n", state)
	return nil
}
