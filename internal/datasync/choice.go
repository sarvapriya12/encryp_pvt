package datasync

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
	"time"
)

// ChoiceAction is the user's decision when an update is pending.
type ChoiceAction string

const (
	ChoiceNone   ChoiceAction = ""
	ChoiceUpdate ChoiceAction = "update"
	ChoiceRemind ChoiceAction = "remind"
	ChoiceSkip   ChoiceAction = "skip"
)

// ShouldNotify reports whether pending should be shown or prompted given the
// current settings and clock.
func ShouldNotify(pending *Manifest, s Settings, now time.Time) bool {
	if pending == nil {
		return false
	}
	if s.SkippedVersion != "" {
		if c, err := CompareVersions(pending.Version, s.SkippedVersion); err == nil && c <= 0 {
			return false
		}
	}
	if s.SnoozedUntil != nil && now.Before(*s.SnoozedUntil) {
		if s.SnoozedForVersion == "" {
			return false
		}
		if c, err := CompareVersions(pending.Version, s.SnoozedForVersion); err == nil && c <= 0 {
			return false
		}
	}
	return true
}

// ChoicePrompt renders the interactive stderr prompt for a pending manifest.
// Critical updates omit the skip option.
func ChoicePrompt(pending *Manifest, current string) string {
	if pending == nil {
		return ""
	}
	summary := pending.Summary
	if r := []rune(summary); len(r) > maxNoticeSummaryRunes {
		summary = string(r[:maxNoticeSummaryRunes])
	}
	tail := ""
	if summary != "" {
		tail = ": " + summary
	}
	if pending.Severity == SeverityCritical {
		return fmt.Sprintf("CRITICAL knowledge update %s is available (in use %s)%s\n  [U]pdate now   [R]emind me later  > ",
			pending.Version, current, tail)
	}
	return fmt.Sprintf("Knowledge update %s is available (in use %s)%s\n  [U]pdate now   [R]emind me later   [S]kip this version  > ",
		pending.Version, current, tail)
}

// DecideChoice is the pure decision function mapping a pending manifest,
// current settings, clock, and user answer to an action and updated settings.
func DecideChoice(pending *Manifest, s Settings, now time.Time, answer string) (ChoiceAction, Settings) {
	if pending == nil {
		return ChoiceNone, s
	}
	if strings.ContainsRune(answer, '\x03') {
		return snoozeSettings(pending, s, now)
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "u", "update", "update now":
		next := ClearChoiceForVersion(s, pending.Version)
		return ChoiceUpdate, next
	case "s", "skip", "skip this version":
		if pending.Severity != SeverityCritical {
			next := s
			next.SkippedVersion = pending.Version
			next.SnoozedUntil = nil
			next.SnoozedForVersion = ""
			return ChoiceSkip, next
		}
		return snoozeSettings(pending, s, now)
	default:
		return snoozeSettings(pending, s, now)
	}
}

func snoozeSettings(pending *Manifest, s Settings, now time.Time) (ChoiceAction, Settings) {
	next := s
	until := now.UTC().Add(DefaultSnoozeDuration)
	next.SnoozedUntil = &until
	next.SnoozedForVersion = pending.Version
	return ChoiceRemind, next
}

// ClearChoiceForVersion clears any snooze or skip state satisfied by version.
func ClearChoiceForVersion(s Settings, version string) Settings {
	next := s
	if next.SnoozedUntil != nil || next.SnoozedForVersion != "" {
		if next.SnoozedForVersion == "" {
			next.SnoozedUntil = nil
		} else if c, err := CompareVersions(version, next.SnoozedForVersion); err == nil && c >= 0 {
			next.SnoozedUntil = nil
			next.SnoozedForVersion = ""
		}
	}
	if next.SkippedVersion != "" {
		if c, err := CompareVersions(version, next.SkippedVersion); err == nil && c >= 0 {
			next.SkippedVersion = ""
		}
	}
	return next
}

// ReadChoiceAnswer reads a single bounded line from r for the choice prompt.
func ReadChoiceAnswer(r io.Reader) string {
	if r == nil {
		return ""
	}
	br := bufio.NewReader(io.LimitReader(r, maxChoiceAnswerBytes))
	line, _ := br.ReadString('\n')
	return line
}

// readAnswer waits for a line or for ctx to end. A read from a terminal cannot
// be cancelled, so it runs on its own goroutine: Ctrl-C arrives as a cancelled
// context and nothing is ever typed. The goroutine ends with the process.
func readAnswer(ctx context.Context, r io.Reader) string {
	if ctx.Err() != nil {
		return ""
	}
	ch := make(chan string, 1)
	go func() { ch <- ReadChoiceAnswer(r) }()
	select {
	case line := <-ch:
		return line
	case <-ctx.Done():
		return ""
	}
}

// PromptOptions configures RunChoice.
type PromptOptions struct {
	Store        *Store
	Fetcher      *Fetcher
	Settings     Settings
	SettingsPath string
	In           io.Reader
	Err          io.Writer
	Now          func() time.Time
}

// RunChoice prompts the user on Err, reads one answer from In, persists any
// settings change, and runs the update if chosen.
func RunChoice(ctx context.Context, opt PromptOptions) (ChoiceAction, error) {
	if opt.Store == nil || opt.Err == nil {
		return ChoiceNone, nil
	}
	now := time.Now
	if opt.Now != nil {
		now = opt.Now
	}
	t := now()
	m := opt.Store.Pending()
	if !ShouldNotify(m, opt.Settings, t) {
		return ChoiceNone, nil
	}
	fmt.Fprint(opt.Err, ChoicePrompt(m, opt.Store.Current()))
	answer := readAnswer(ctx, opt.In)
	action, next := DecideChoice(m, opt.Settings, t, answer)
	switch action {
	case ChoiceUpdate:
		if !strings.HasSuffix(answer, "\n") {
			fmt.Fprintln(opt.Err)
		}
		if opt.Fetcher == nil {
			err := fmt.Errorf("no data host configured")
			fmt.Fprintf(opt.Err, "update failed, nothing was changed: %v\n", err)
			return ChoiceUpdate, err
		}
		res, err := opt.Store.Update(ctx, opt.Fetcher, false)
		if err != nil {
			fmt.Fprintf(opt.Err, "update failed, nothing was changed: %v\n", err)
			return ChoiceUpdate, err
		}
		if opt.SettingsPath != "" {
			_ = SaveSettings(opt.SettingsPath, next)
		}
		switch {
		case res.UpToDate:
			fmt.Fprintf(opt.Err, "up to date: %s\n", res.Manifest.Version)
		case res.Installed:
			fmt.Fprintf(opt.Err, "installed %s (was %s); `encrypp-inv data rollback` returns to the previous data\n", res.Manifest.Version, res.Previous)
			if res.Manifest.Summary != "" {
				fmt.Fprintf(opt.Err, "%s\n", res.Manifest.Summary)
			}
		}
	case ChoiceRemind:
		if opt.SettingsPath != "" {
			if err := SaveSettings(opt.SettingsPath, next); err != nil {
				return ChoiceRemind, err
			}
		}
		if !strings.HasSuffix(answer, "\n") {
			fmt.Fprintln(opt.Err)
		}
		fmt.Fprintf(opt.Err, "snoozed knowledge update %s for 24 hours\n", m.Version)
	case ChoiceSkip:
		if opt.SettingsPath != "" {
			if err := SaveSettings(opt.SettingsPath, next); err != nil {
				return ChoiceSkip, err
			}
		}
		if !strings.HasSuffix(answer, "\n") {
			fmt.Fprintln(opt.Err)
		}
		fmt.Fprintf(opt.Err, "skipped knowledge update %s; run `encrypp-inv data update` to install it later\n", m.Version)
	}
	return action, nil
}
