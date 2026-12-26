package datasync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Environment variables read by the update notice. The process passes a getenv
// function; this package never reads the environment itself.
const (
	EnvNoUpdateCheck    = "ENCRYP_NO_UPDATE_CHECK"
	EnvNoUpdateNotifier = "NO_UPDATE_NOTIFIER"
	EnvDoNotTrack       = "DO_NOT_TRACK"
	EnvOffline          = "ENCRYP_OFFLINE" // set by the global --offline flag
)

// Defaults for the notice.
const (
	DefaultCheckInterval  = 24 * time.Hour
	updateCommandHint     = "encrypp-inv data update"
	disableCommandHint    = "encrypp-inv data notice off"
	maxNoticeSummaryRunes = MaxSummaryRunes
)

// ciVars are environment variables that mark a CI run. Any of them set to a
// value other than empty, "0" or "false" counts. A CI run never checks.
var ciVars = []string{
	"CI", "CONTINUOUS_INTEGRATION", "BUILD_NUMBER", "GITHUB_ACTIONS", "GITLAB_CI",
	"CIRCLECI", "TRAVIS", "JENKINS_URL", "TF_BUILD", "BUILDKITE", "TEAMCITY_VERSION",
	"APPVEYOR", "CODEBUILD_BUILD_ID", "DRONE", "BITBUCKET_BUILD_NUMBER",
}

// InCI reports whether the environment looks like a CI system.
func InCI(getenv func(string) string) bool {
	for _, k := range ciVars {
		v := strings.ToLower(strings.TrimSpace(getenv(k)))
		if v != "" && v != "0" && v != "false" {
			return true
		}
	}
	return false
}

// NoticeDisabledReason returns why the update notice must not run, or "" when
// it may. Order: offline, the opt-out variables (any non-empty value, the way
// NO_COLOR works), CI, not a terminal, the user setting.
func NoticeDisabledReason(getenv func(string) string, isTTY, settingEnabled bool) string {
	if getenv == nil {
		return "no environment"
	}
	if getenv(EnvOffline) != "" {
		return "offline mode"
	}
	for _, k := range []string{EnvNoUpdateCheck, EnvNoUpdateNotifier, EnvDoNotTrack} {
		if getenv(k) != "" {
			return k + " is set"
		}
	}
	if InCI(getenv) {
		return "running in CI"
	}
	if !isTTY {
		return "output is not a terminal"
	}
	if !settingEnabled {
		return "turned off with `" + disableCommandHint + "`"
	}
	return ""
}

// Settings is the small user setting file for this package. It lives in the
// user config directory, not the cache, so clearing the cache keeps the choice.
type Settings struct {
	UpdateCheck       *bool      `json:"update_check,omitempty"` // nil means on
	SkippedVersion    string     `json:"skipped_version,omitempty"`
	SnoozedUntil      *time.Time `json:"snoozed_until,omitempty"`
	SnoozedForVersion string     `json:"snoozed_for_version,omitempty"`
}

// UpdateCheckEnabled reports the setting (default on).
func (s Settings) UpdateCheckEnabled() bool { return s.UpdateCheck == nil || *s.UpdateCheck }

// LoadSettings reads the file; a missing file is the default.
func LoadSettings(path string) (Settings, error) {
	raw, err := readCapped(path, 4096)
	if errors.Is(err, fs.ErrNotExist) {
		return Settings{}, nil
	}
	if err != nil {
		return Settings{}, err
	}
	var s Settings
	if err := strictJSON(raw, &s); err != nil {
		return Settings{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// SaveSettings writes the file.
func SaveSettings(path string, s Settings) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Notice is what the user is told.
type Notice struct {
	Version  string
	Current  string
	Severity string
	Summary  string
}

// Text renders the notice for stderr. Critical updates are louder but remain
// skippable: nothing is ever applied automatically.
func (n Notice) Text() string {
	var b strings.Builder
	if n.Severity == SeverityCritical {
		fmt.Fprintf(&b, "\n!! CRITICAL knowledge data update available: %s (in use: %s)\n", n.Version, n.Current)
		if n.Summary != "" {
			fmt.Fprintf(&b, "!! %s\n", n.Summary)
		}
		fmt.Fprintf(&b, "!! Run \"%s\" to install it. It is never applied automatically; until you update, results use the older data.\n\n", updateCommandHint)
		return b.String()
	}
	fmt.Fprintf(&b, "note: knowledge data update available: %s (in use: %s). Run \"%s\" to install it.\n", n.Version, n.Current, updateCommandHint)
	if n.Summary != "" {
		fmt.Fprintf(&b, "      %s\n", n.Summary)
	}
	return b.String()
}

// Notifier runs the once-a-day background check and prints the notice. All of
// its inputs are injected (environment, clock, terminal state), so tests need
// no real environment and no wall clock.
type Notifier struct {
	Store          *Store
	Fetcher        *Fetcher // nil: no network, cached notice only
	Getenv         func(string) string
	IsTTY          bool
	SettingEnabled bool
	Settings       Settings         // optional; suppresses notice for skipped/snoozed versions
	Now            func() time.Time // nil means time.Now
	Timeout        time.Duration    // 0 means DefaultNoticeTimeout
	Interval       time.Duration    // 0 means DefaultCheckInterval
}

// Job is one run's notice. A nil *Job is valid and does nothing.
type Job struct {
	store    *Store
	settings Settings
	now      func() time.Time
	done     chan struct{} // nil when no network check was started
	cancel   context.CancelFunc
	started  time.Time
	timeout  time.Duration
}

// Start decides, without blocking, whether this run may check. If the check is
// due it starts it in the background and returns at once. It returns nil when
// the notice is disabled.
func (n *Notifier) Start(ctx context.Context) *Job {
	if NoticeDisabledReason(n.Getenv, n.IsTTY, n.SettingEnabled) != "" || n.Store == nil {
		return nil
	}
	now := time.Now
	if n.Now != nil {
		now = n.Now
	}
	timeout, interval := n.Timeout, n.Interval
	if timeout <= 0 {
		timeout = DefaultNoticeTimeout
	}
	if interval <= 0 {
		interval = DefaultCheckInterval
	}
	j := &Job{store: n.Store, settings: n.Settings, now: now, timeout: timeout, started: time.Now(), cancel: func() {}}
	if n.Fetcher == nil {
		return j
	}
	t := now()
	if last, ok := n.Store.LastCheck(); ok && !last.After(t) && t.Sub(last) < interval {
		return j // checked recently: show the cached notice only
	}
	// Record the attempt first: a failed or interrupted check is not retried
	// on every run. If the cache cannot be written we do not check at all.
	if err := n.Store.MarkChecked(t); err != nil {
		return j
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	j.cancel = cancel
	j.done = make(chan struct{})
	f := *n.Fetcher
	go func() {
		defer close(j.done)
		raw, err := f.Manifest(cctx)
		if err != nil {
			return // offline or a bad server: stay quiet, keep the cached notice
		}
		_, err = n.Store.PreCheck(raw)
		switch {
		case err == nil:
			_ = n.Store.SavePending(raw)
		case errors.Is(err, ErrUpToDate) || errors.Is(err, ErrRollback) || errors.Is(err, ErrExpired):
			_ = n.Store.ClearPending()
		}
	}()
	return j
}

// Cancel abandons a running check (the run was interrupted) and prints nothing.
func (j *Job) Cancel() {
	if j != nil {
		j.cancel()
	}
}

// Wait waits for a running check only for what is left of its time budget.
func (j *Job) Wait() {
	if j == nil {
		return
	}
	if j.done != nil {
		if remaining := j.timeout - time.Since(j.started); remaining > 0 {
			timer := time.NewTimer(remaining)
			select {
			case <-j.done:
			case <-timer.C:
			}
			timer.Stop()
		}
		j.cancel()
	}
}

// Finish waits for a running check only for what is left of its time budget,
// then prints the notice, if any, to w (stderr). The notice comes from the
// cached, re-verified manifest, so it repeats on every run until the user
// updates.
func (j *Job) Finish(w io.Writer) {
	if j == nil {
		return
	}
	j.Wait()
	now := time.Now
	if j.now != nil {
		now = j.now
	}
	if m := j.store.Pending(); m != nil && ShouldNotify(m, j.settings, now()) {
		summary := m.Summary
		if r := []rune(summary); len(r) > maxNoticeSummaryRunes {
			summary = string(r[:maxNoticeSummaryRunes])
		}
		fmt.Fprint(w, Notice{Version: m.Version, Current: j.store.Current(), Severity: m.Severity, Summary: summary}.Text())
	}
}
