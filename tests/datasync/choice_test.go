package datasync_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/commands"
	"encrypinv/internal/datasync"
)

func TestDecideChoiceTable(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	wantSnooze := now.Add(datasync.DefaultSnoozeDuration)
	normal := &datasync.Manifest{Version: "2026.12.3", Severity: datasync.SeverityNormal, Summary: "new primitives"}
	critical := &datasync.Manifest{Version: "2026.12.3", Severity: datasync.SeverityCritical, Summary: "urgent fix"}

	cases := []struct {
		name        string
		pending     *datasync.Manifest
		settings    datasync.Settings
		answer      string
		wantAction  datasync.ChoiceAction
		wantSkip    string
		wantSnooze  *time.Time
		wantSnoozeV string
	}{
		{
			name:       "nil manifest",
			pending:    nil,
			answer:     "u",
			wantAction: datasync.ChoiceNone,
		},
		{
			name:       "update lowercase u",
			pending:    normal,
			settings:   datasync.Settings{SkippedVersion: "2026.12.2", SnoozedUntil: &wantSnooze, SnoozedForVersion: "2026.12.3"},
			answer:     "u\n",
			wantAction: datasync.ChoiceUpdate,
		},
		{
			name:       "update uppercase word",
			pending:    normal,
			answer:     "  UPDATE NOW \r\n",
			wantAction: datasync.ChoiceUpdate,
		},
		{
			name:        "remind r",
			pending:     normal,
			answer:      "r\n",
			wantAction:  datasync.ChoiceRemind,
			wantSnooze:  &wantSnooze,
			wantSnoozeV: "2026.12.3",
		},
		{
			name:        "remind enter",
			pending:     normal,
			answer:      "\n",
			wantAction:  datasync.ChoiceRemind,
			wantSnooze:  &wantSnooze,
			wantSnoozeV: "2026.12.3",
		},
		{
			name:        "remind eof",
			pending:     normal,
			answer:      "",
			wantAction:  datasync.ChoiceRemind,
			wantSnooze:  &wantSnooze,
			wantSnoozeV: "2026.12.3",
		},
		{
			name:        "remind ctrl-c",
			pending:     normal,
			answer:      "\x03",
			wantAction:  datasync.ChoiceRemind,
			wantSnooze:  &wantSnooze,
			wantSnoozeV: "2026.12.3",
		},
		{
			name:       "skip normal s",
			pending:    normal,
			answer:     "s\n",
			wantAction: datasync.ChoiceSkip,
			wantSkip:   "2026.12.3",
		},
		{
			name:       "skip normal word",
			pending:    normal,
			answer:     "Skip This Version\n",
			wantAction: datasync.ChoiceSkip,
			wantSkip:   "2026.12.3",
		},
		{
			name:        "critical ignores skip and snoozes",
			pending:     critical,
			answer:      "s\n",
			wantAction:  datasync.ChoiceRemind,
			wantSnooze:  &wantSnooze,
			wantSnoozeV: "2026.12.3",
		},
		{
			name:       "critical allows update",
			pending:    critical,
			answer:     "U\n",
			wantAction: datasync.ChoiceUpdate,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			act, next := datasync.DecideChoice(tc.pending, tc.settings, now, tc.answer)
			if act != tc.wantAction {
				t.Fatalf("action = %q, want %q", act, tc.wantAction)
			}
			if next.SkippedVersion != tc.wantSkip {
				t.Fatalf("skipped_version = %q, want %q", next.SkippedVersion, tc.wantSkip)
			}
			if tc.wantSnooze == nil {
				if next.SnoozedUntil != nil {
					t.Fatalf("snoozed_until = %v, want nil", next.SnoozedUntil)
				}
			} else if next.SnoozedUntil == nil || !next.SnoozedUntil.Equal(*tc.wantSnooze) {
				t.Fatalf("snoozed_until = %v, want %v", next.SnoozedUntil, tc.wantSnooze)
			}
			if next.SnoozedForVersion != tc.wantSnoozeV {
				t.Fatalf("snoozed_for_version = %q, want %q", next.SnoozedForVersion, tc.wantSnoozeV)
			}
		})
	}
}

func TestShouldNotifyTable(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	future := now.Add(12 * time.Hour)
	past := now.Add(-1 * time.Minute)
	v3 := &datasync.Manifest{Version: "2026.12.3"}
	v4 := &datasync.Manifest{Version: "2026.12.4"}

	cases := []struct {
		name     string
		pending  *datasync.Manifest
		settings datasync.Settings
		want     bool
	}{
		{"nil manifest", nil, datasync.Settings{}, false},
		{"fresh manifest", v3, datasync.Settings{}, true},
		{"skipped same version", v3, datasync.Settings{SkippedVersion: "2026.12.3"}, false},
		{"skipped older than skipped", v3, datasync.Settings{SkippedVersion: "2026.12.4"}, false},
		{"newer than skipped", v4, datasync.Settings{SkippedVersion: "2026.12.3"}, true},
		{"snoozed same version active", v3, datasync.Settings{SnoozedUntil: &future, SnoozedForVersion: "2026.12.3"}, false},
		{"snoozed expired", v3, datasync.Settings{SnoozedUntil: &past, SnoozedForVersion: "2026.12.3"}, true},
		{"newer version during snooze", v4, datasync.Settings{SnoozedUntil: &future, SnoozedForVersion: "2026.12.3"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := datasync.ShouldNotify(tc.pending, tc.settings, now); got != tc.want {
				t.Fatalf("ShouldNotify = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSettingsBackwardCompatibleAndStrict(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "old.json")
	if err := os.WriteFile(oldPath, []byte("{\"update_check\": false}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := datasync.LoadSettings(oldPath)
	if err != nil || s.UpdateCheckEnabled() || s.SkippedVersion != "" || s.SnoozedUntil != nil {
		t.Fatalf("old settings load: %+v err=%v", s, err)
	}

	// Saving default + skipped_version produces compact JSON without empty snooze fields.
	s.SkippedVersion = "2026.12.3"
	newPath := filepath.Join(dir, "new.json")
	if err := datasync.SaveSettings(newPath, s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(newPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "snoozed_until") || strings.Contains(string(raw), "snoozed_for_version") {
		t.Fatalf("empty snooze fields were not omitted:\n%s", raw)
	}
	s2, err := datasync.LoadSettings(newPath)
	if err != nil || s2.SkippedVersion != "2026.12.3" || s2.UpdateCheckEnabled() {
		t.Fatalf("round-trip: %+v err=%v", s2, err)
	}

	// Unknown fields remain rejected (strict JSON).
	badPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPath, []byte("{\"unknown_field\": 1}\n"), 0o600)
	if _, err := datasync.LoadSettings(badPath); err == nil {
		t.Fatal("expected strictJSON error on unknown field")
	}
}

func TestChoicePromptFormat(t *testing.T) {
	t.Parallel()
	normal := &datasync.Manifest{Version: "2026.12.3", Severity: datasync.SeverityNormal, Summary: "added ML-DSA"}
	got := datasync.ChoicePrompt(normal, "2026.12.1")
	want := "Knowledge update 2026.12.3 is available (in use 2026.12.1): added ML-DSA\n  [U]pdate now   [R]emind me later   [S]kip this version  > "
	if got != want {
		t.Fatalf("normal prompt:\ngot:  %q\nwant: %q", got, want)
	}

	critical := &datasync.Manifest{Version: "2026.12.3", Severity: datasync.SeverityCritical, Summary: "security fix"}
	cgot := datasync.ChoicePrompt(critical, "2026.12.1")
	if !strings.Contains(cgot, "CRITICAL") || strings.Contains(cgot, "[S]kip") || !strings.Contains(cgot, "[U]pdate now") || !strings.Contains(cgot, "[R]emind me later") {
		t.Fatalf("critical prompt unexpected: %q", cgot)
	}
}

func TestChoiceCLIFlows(t *testing.T) {
	t.Parallel()

	runInteractive := func(t *testing.T, c *cli, stdin string, args ...string) (int, string, string) {
		t.Helper()
		var out, errb bytes.Buffer
		env := &commands.Env{
			Stdin:     strings.NewReader(stdin),
			Stdout:    &out,
			Stderr:    &errb,
			IsTTY:     c.tty,
			StdinTTY:  c.tty,
			StderrTTY: c.tty,
			Version:   "1.0.0",
			Getenv:    func(k string) string { return c.env[k] },
		}
		env2, rest := commands.ApplyGlobalFlags(env, args)
		code := commands.Run(context.Background(), rest, env2)
		return code, out.String(), errb.String()
	}

	t.Run("update now installs via prompt", func(t *testing.T) {
		t.Parallel()
		pub, sk := newKey(t)
		host := newPlainHost(t)
		host.publish(makePkg(t, treeRev(t, 1), "2026.12.1", sk, func(m *datasync.Manifest) { m.Summary = "first update" }))
		c := newCLI(t, datasync.EnvDataURL, host.URL)
		c.trust(pub)
		c.tty = true

		code, _, errs := runInteractive(t, c, "u\n", "knowledge", "resolve", "sha256")
		if code != 0 {
			t.Fatalf("exit %d stderr=%q", code, errs)
		}
		if !strings.Contains(errs, "Knowledge update 2026.12.1 is available (in use 2026.12.0): first update") {
			t.Fatalf("missing prompt: %q", errs)
		}
		if !strings.Contains(errs, "installed 2026.12.1") {
			t.Fatalf("update did not install: %q", errs)
		}
		if _, statusOut, _ := c.do("data", "status"); !strings.Contains(statusOut, "cache 2026.12.1") {
			t.Fatalf("status after prompt update:\n%s", statusOut)
		}
	})

	t.Run("remind me later snoozes and repeats after 24h", func(t *testing.T) {
		t.Parallel()
		pub, sk := newKey(t)
		host := newPlainHost(t)
		host.publish(makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
		c := newCLI(t, datasync.EnvDataURL, host.URL)
		c.trust(pub)
		c.tty = true

		// Enter snoozes.
		_, _, errs1 := runInteractive(t, c, "\n", "knowledge", "resolve", "sha256")
		if !strings.Contains(errs1, "[U]pdate now") || !strings.Contains(errs1, "snoozed") {
			t.Fatalf("first run: %q", errs1)
		}
		// Immediately after, no prompt and not installed.
		_, _, errs2 := runInteractive(t, c, "u\n", "knowledge", "resolve", "sha256")
		if strings.Contains(errs2, "Knowledge update") || strings.Contains(errs2, "installed") {
			t.Fatalf("should be snoozed, got: %q", errs2)
		}
		if _, statusOut, _ := c.do("data", "status"); !strings.Contains(statusOut, "baseline 2026.12.0") || !strings.Contains(statusOut, "snoozed until:") {
			t.Fatalf("status while snoozed:\n%s", statusOut)
		}
		// Advance settings past snooze expiry (simulate 24h later).
		settingsPath := filepath.Join(c.env["ENCRYP_CONFIG_DIR"], "data.json")
		s, err := datasync.LoadSettings(settingsPath)
		if err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-time.Minute)
		s.SnoozedUntil = &past
		if err := datasync.SaveSettings(settingsPath, s); err != nil {
			t.Fatal(err)
		}
		_, _, errs3 := runInteractive(t, c, "u\n", "knowledge", "resolve", "sha256")
		if !strings.Contains(errs3, "installed 2026.12.1") {
			t.Fatalf("expected prompt again after snooze expired: %q", errs3)
		}
	})

	t.Run("skip this version remembers, newer asks again, data update still installs", func(t *testing.T) {
		t.Parallel()
		pub, sk := newKey(t)
		host := newPlainHost(t)
		host.publish(makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
		c := newCLI(t, datasync.EnvDataURL, host.URL)
		c.trust(pub)
		c.tty = true

		_, _, errs1 := runInteractive(t, c, "s\n", "knowledge", "resolve", "sha256")
		if !strings.Contains(errs1, "skipped knowledge update 2026.12.1") {
			t.Fatalf("skip stderr: %q", errs1)
		}
		// Next run for same version does not prompt.
		_, _, errs2 := runInteractive(t, c, "u\n", "knowledge", "resolve", "sha256")
		if strings.Contains(errs2, "Knowledge update") || strings.Contains(errs2, "installed") {
			t.Fatalf("prompted again for skipped version: %q", errs2)
		}
		// data status shows skipped version (text & json).
		_, statusText, _ := c.do("data", "status")
		if !strings.Contains(statusText, "skipped version: 2026.12.1") {
			t.Fatalf("status missing skipped version:\n%s", statusText)
		}
		_, statusJS, _ := c.do("data", "status", "--json")
		var js map[string]any
		if json.Unmarshal([]byte(statusJS), &js) != nil || js["skipped_version"] != "2026.12.1" {
			t.Fatalf("status json missing skipped_version: %s", statusJS)
		}
		// data update still installs the skipped version on explicit request.
		code, updOut, updErr := c.do("data", "update")
		if code != 0 || !strings.Contains(updOut, "installed 2026.12.1") {
			t.Fatalf("explicit data update failed: %d out=%q err=%q", code, updOut, updErr)
		}

		// A newer version asks again even when an earlier version was skipped.
		host.publish(makePkg(t, treeRev(t, 2), "2026.12.2", sk, nil))
		if code, _, e := c.do("data", "update", "--check"); code != 0 {
			t.Fatalf("check 2026.12.2 failed: %s", e)
		}
		_, _, errs3 := runInteractive(t, c, "s\n", "knowledge", "resolve", "sha256")
		if !strings.Contains(errs3, "skipped knowledge update 2026.12.2") {
			t.Fatalf("skip 2026.12.2 stderr: %q", errs3)
		}
		// Publish 2026.12.3 directly into pending-manifest (simulating next-day check) and prompt again.
		p3 := makePkg(t, treeRev(t, 3), "2026.12.3", sk, nil)
		host.publish(p3)
		if code, _, e := c.do("data", "update", "--check"); code != 0 {
			t.Fatalf("check failed: %s", e)
		}
		_, _, errs4 := runInteractive(t, c, "r\n", "knowledge", "resolve", "sha256")
		if !strings.Contains(errs4, "Knowledge update 2026.12.3 is available") {
			t.Fatalf("newer version should ask again: %q", errs4)
		}
	})

	t.Run("critical omits skip and never skips", func(t *testing.T) {
		t.Parallel()
		pub, sk := newKey(t)
		host := newPlainHost(t)
		host.publish(makePkg(t, treeRev(t, 1), "2026.12.1", sk, func(m *datasync.Manifest) {
			m.Severity = datasync.SeverityCritical
			m.Summary = "critical patch"
		}))
		c := newCLI(t, datasync.EnvDataURL, host.URL)
		c.trust(pub)
		c.tty = true

		_, _, errs := runInteractive(t, c, "s\n", "knowledge", "resolve", "sha256")
		if strings.Contains(errs, "[S]kip") || !strings.Contains(errs, "CRITICAL") || !strings.Contains(errs, "snoozed") {
			t.Fatalf("critical prompt should omit skip and treat s as remind: %q", errs)
		}
		_, statusText, _ := c.do("data", "status")
		if strings.Contains(statusText, "skipped version:") {
			t.Fatalf("critical version was skipped:\n%s", statusText)
		}
	})

	t.Run("never prompts in machine formats, offline, CI, or non-TTY stdin/stderr", func(t *testing.T) {
		t.Parallel()
		pub, sk := newKey(t)
		host := newPlainHost(t)
		host.publish(makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))

		cases := []struct {
			name      string
			stdinTTY  bool
			stderrTTY bool
			stdoutTTY bool
			extra     []string
			args      []string
		}{
			{"stdin not tty", false, true, true, nil, []string{"knowledge", "resolve", "sha256"}},
			{"stderr not tty", true, false, true, nil, []string{"knowledge", "resolve", "sha256"}},
			{"CI", true, true, true, []string{"CI", "true"}, []string{"knowledge", "resolve", "sha256"}},
			{"offline flag", true, true, true, nil, []string{"--offline", "knowledge", "resolve", "sha256"}},
			{"knowledge json", true, true, true, nil, []string{"knowledge", "list", "--json"}},
			{"scan format json", true, true, true, nil, []string{"scan", "--format", "json", "testdata_missing_ok_check"}},
			{"scan format sarif", true, true, true, nil, []string{"scan", "--format=sarif", "testdata_missing_ok_check"}},
			{"scan format cbom", true, true, true, nil, []string{"scan", "--format", "cbom", "testdata_missing_ok_check"}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				c := newCLI(t, append([]string{datasync.EnvDataURL, host.URL}, tc.extra...)...)
				c.trust(pub)
				var out, errb bytes.Buffer
				env := &commands.Env{
					Stdin:     strings.NewReader("u\n"),
					Stdout:    &out,
					Stderr:    &errb,
					IsTTY:     tc.stdoutTTY,
					StdinTTY:  tc.stdinTTY,
					StderrTTY: tc.stderrTTY,
					Version:   "1.0.0",
					Getenv:    func(k string) string { return c.env[k] },
				}
				env2, rest := commands.ApplyGlobalFlags(env, tc.args)
				commands.Run(context.Background(), rest, env2)
				if strings.Contains(errb.String(), "[U]pdate now") || strings.Contains(errb.String(), "installed 2026.12.1") {
					t.Fatalf("unexpectedly prompted/updated in %s: stderr=%q", tc.name, errb.String())
				}
				if _, statusOut, _ := c.do("data", "status"); !strings.Contains(statusOut, "baseline 2026.12.0") {
					t.Fatalf("unexpectedly installed update in %s:\n%s", tc.name, statusOut)
				}
			})
		}
	})
}
