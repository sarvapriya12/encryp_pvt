package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// runRecord is one run of release, data, rollback or export, written whether it worked or not.
type runRecord struct {
	Command  string `json:"command"`
	Version  string `json:"version,omitempty"`
	DryRun   bool   `json:"dry_run,omitempty"`
	Result   string `json:"result"` // ok or failed
	Error    string `json:"error,omitempty"`
	Commit   string `json:"commit,omitempty"`
	Started  string `json:"started"`
	Finished string `json:"finished"`
	Seconds  int    `json:"seconds"`
	Actor    string `json:"actor,omitempty"`
	RunID    string `json:"run_id,omitempty"`
}

// recordRun saves how a run ended, so the status page can list builds with their times.
func (a *app) recordRun(cmd string, runErr error) {
	if a.started.IsZero() {
		return
	}
	end := time.Now()
	r := runRecord{Command: cmd, Version: a.runVersion, DryRun: a.runDry, Result: "ok", Commit: short(a.runCommit),
		Started: a.started.UTC().Format(time.RFC3339), Finished: end.UTC().Format(time.RFC3339),
		Seconds: int(end.Sub(a.started).Seconds()), Actor: os.Getenv("GITHUB_ACTOR"), RunID: os.Getenv("GITHUB_RUN_ID")}
	if runErr != nil {
		r.Result, r.Error = "failed", truncate(firstLine(runErr.Error()), 300)
	}
	dir := filepath.Join(a.cfg.State, "runs")
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	name := a.started.UTC().Format("20060102-150405") + "-" + cmd
	if a.runVersion != "" {
		name += "-" + a.runVersion
	}
	if os.WriteFile(filepath.Join(dir, name+".json"), append(b, '\n'), 0o600) == nil {
		pruneOldest(dir, 200)
	}
}

// fmtDuration writes seconds as "2m 14s".
func fmtDuration(sec int) string {
	switch {
	case sec < 60:
		return fmt.Sprintf("%ds", sec)
	case sec < 3600:
		return fmt.Sprintf("%dm %02ds", sec/60, sec%60)
	}
	return fmt.Sprintf("%dh %02dm", sec/3600, sec%3600/60)
}

type runLine struct {
	Started, Command, Version, Result, Duration, Commit, Error string
	OK                                                         bool
}

// recentRuns reads the newest n run records.
func (a *app) recentRuns(n int) []runLine {
	entries, _ := os.ReadDir(filepath.Join(a.cfg.State, "runs"))
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	var out []runLine
	for _, name := range names {
		if len(out) == n {
			break
		}
		b, err := os.ReadFile(filepath.Join(a.cfg.State, "runs", name))
		var r runRecord
		if err != nil || json.Unmarshal(b, &r) != nil {
			continue
		}
		cmd := r.Command
		if r.DryRun {
			cmd += " (dry run)"
		}
		out = append(out, runLine{Started: strings.Replace(strings.TrimSuffix(r.Started, "Z"), "T", " ", 1), Command: cmd, Version: r.Version, Result: r.Result,
			Duration: fmtDuration(r.Seconds), Commit: r.Commit, Error: r.Error, OK: r.Result == "ok"})
	}
	return out
}

// summaryLine is one run in a Discord message.
func summaryLine(r runLine) string {
	res := "ok"
	if !r.OK {
		res = "FAILED"
	}
	what := r.Command
	if r.Version != "" {
		what += " " + r.Version
	}
	return fmt.Sprintf("%s  %s  %s  %s", r.Started, what, res, r.Duration)
}
