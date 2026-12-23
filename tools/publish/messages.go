package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// stepRec is one named stage of a run with how long it took and how it ended.
type stepRec struct {
	Name    string
	Seconds int
	Result  string // ok, failed or skipped
	Note    string
}

// tailBuf keeps the last few kilobytes of the log, to show where a failure happened.
type tailBuf struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tailBuf) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > 8192 {
		t.buf = t.buf[len(t.buf)-8192:]
	}
	return len(p), nil
}

// lines returns the last n non-empty lines.
func (t *tailBuf) lines(n int) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for _, l := range strings.Split(string(t.buf), "\n") {
		if l = strings.TrimRight(l, "\r "); l != "" {
			out = append(out, l)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

// teeTail adds the tail buffer to the log.
func (a *app) teeTail() {
	a.tail = &tailBuf{}
	a.log = io.MultiWriter(a.log, a.tail)
}

// timed runs one stage, records how long it took and logs it. A stage that calls skipped() counts as skipped.
func (a *app) timed(name string, fn func() error) error {
	a.logf("== %s", name)
	start := time.Now()
	a.skipNote = ""
	err := fn()
	rec := stepRec{Name: name, Seconds: int(time.Since(start).Seconds()), Result: "ok"}
	switch {
	case err != nil:
		rec.Result, rec.Note = "failed", firstLine(err.Error())
	case a.skipNote != "":
		rec.Result, rec.Note = "skipped", a.skipNote
	}
	a.skipNote = ""
	a.steps = append(a.steps, rec)
	a.logf("== %s: %s (%s)", name, rec.Result, fmtDuration(rec.Seconds))
	return err
}

// markSkipped lets a stage say it chose not to run.
func (a *app) markSkipped(why string) { a.skipNote = why }

// runURL is the link to this run in GitHub, when it was started from there.
func runURL() string {
	srv, repo, id := os.Getenv("GITHUB_SERVER_URL"), os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_RUN_ID")
	if srv == "" || repo == "" || id == "" {
		return ""
	}
	return srv + "/" + repo + "/actions/runs/" + id
}

func stepsBlock(steps []stepRec) string {
	if len(steps) == 0 {
		return ""
	}
	var b strings.Builder
	for _, s := range steps {
		mark := map[string]string{"ok": "✅", "failed": "❌", "skipped": "⚪"}[s.Result]
		fmt.Fprintf(&b, "%s %s: %s", mark, s.Name, fmtDuration(s.Seconds))
		if s.Note != "" {
			b.WriteString(" (" + s.Note + ")")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (a *app) actorLine() string {
	if who := os.Getenv("GITHUB_ACTOR"); who != "" {
		return " started by " + who
	}
	return ""
}

// startMessage tells the releases channel what is about to happen and in what order.
func (a *app) startMessage(kind, version, commit string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "🚀 **%s %s started**%s\n", kind, version, a.actorLine())
	fmt.Fprintf(&b, "Commit `%s`. Target: %s\n", short(commit), a.cfg.Base)
	b.WriteString("What happens, in order: checks on the commit, tests, build and sign, verify, deploy, live check, update test, save a copy for rollback. The source goes to the public repository afterwards, only if everything passed.\n")
	if u := runURL(); u != "" {
		b.WriteString("Run: " + u + "\n")
	}
	return b.String()
}

// successMessage is the one detailed report of a finished release.
func (a *app) successMessage(label, summary, commit string) string {
	total := fmtDuration(int(time.Since(a.started).Seconds()))
	var b strings.Builder
	fmt.Fprintf(&b, "✅ **%s is live** (took %s)\n", label, total)
	fmt.Fprintf(&b, "Change: %s\nLive at: %s\nCommit `%s`\n", summary, a.cfg.Base, short(commit))
	if u := runURL(); u != "" {
		b.WriteString("Run: " + u + "\n")
	}
	b.WriteString("\n" + stepsBlock(a.steps))
	b.WriteString("\nA copy was saved, so `rollback` can put the previous version back.")
	return b.String()
}

// failureMessage explains what failed, why, what the live site looks like now, and the last log lines.
func (a *app) failureMessage(step string, err error) string {
	var b strings.Builder
	fmt.Fprintf(&b, "❌ **Publishing failed at: %s** (after %s)\n", step, fmtDuration(int(time.Since(a.started).Seconds())))
	fmt.Fprintf(&b, "Why: %s\n", firstLine(err.Error()))
	switch {
	case a.rolledBack:
		b.WriteString("Live site: the new files were deployed, the checks failed, and the previous deployment was put back.\n")
	case a.deployed:
		b.WriteString("Live site: the new files WERE deployed and could not be put back automatically. Run `publish rollback` on the server.\n")
	default:
		b.WriteString("Live site: unchanged, nothing was deployed.\n")
	}
	if u := runURL(); u != "" {
		b.WriteString("Run: " + u + "\n")
	}
	if blk := stepsBlock(a.steps); blk != "" {
		b.WriteString("\nSteps so far:\n" + blk)
	}
	if a.tail != nil {
		if ls := a.tail.lines(8); len(ls) > 0 {
			tail := truncate(strings.Join(ls, "\n"), 700)
			b.WriteString("\nLast log lines:\n```\n" + strings.ReplaceAll(tail, "```", "'''") + "\n```")
		}
	}
	return b.String()
}
