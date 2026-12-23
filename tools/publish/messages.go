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

// Discord shows "## " as a heading, "### " as a sub-heading and "-# " as small grey text. Steps and
// log lines go inside code blocks so the columns line up. No emoji: only plain text symbols.
const (
	symOK   = "\u2713" // check mark
	symFail = "\u2717" // ballot x
	symSkip = "\u25cb" // white circle
	symPtr  = "\u25b8" // pointer
)

// codeBlock wraps lines in a code block (any fence inside the text is defused).
func codeBlock(text string) string {
	return "```\n" + strings.ReplaceAll(strings.TrimRight(text, "\n"), "```", "'''") + "\n```\n"
}

// stepsBlock lists the stages with a symbol, the name and the time, in a code block.
func stepsBlock(steps []stepRec) string {
	if len(steps) == 0 {
		return ""
	}
	width := 0
	for _, s := range steps {
		if n := len([]rune(s.Name)); n > width {
			width = n
		}
	}
	var b strings.Builder
	for _, s := range steps {
		mark := map[string]string{"ok": symOK, "failed": symFail, "skipped": symSkip}[s.Result]
		pad := strings.Repeat(" ", width-len([]rune(s.Name)))
		fmt.Fprintf(&b, "%s %s%s  %s", mark, s.Name, pad, fmtDuration(s.Seconds))
		if s.Note != "" {
			b.WriteString("  - " + s.Note)
		}
		b.WriteString("\n")
	}
	return codeBlock(b.String())
}

func (a *app) actorLine() string {
	if who := os.Getenv("GITHUB_ACTOR"); who != "" {
		return " \u00b7 started by " + who
	}
	return ""
}

func runLink() string {
	if u := runURL(); u != "" {
		return "Run: " + u + "\n"
	}
	return ""
}

// startMessage tells the releases channel what is about to happen and in what order.
func (a *app) startMessage(kind, version, commit string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s %s %s started\n", symPtr, kind, version)
	fmt.Fprintf(&b, "-# commit %s \u00b7 target %s%s\n\n", short(commit), a.cfg.Base, a.actorLine())
	b.WriteString("### Plan\n")
	b.WriteString(codeBlock("1  checks on the commit\n2  tests\n3  build and sign\n4  verify\n5  deploy\n6  live check\n7  update test\n8  save a copy for rollback"))
	b.WriteString("The source goes to the public repository afterwards, only if everything passed.\n")
	b.WriteString(runLink())
	return b.String()
}

// successMessage is the one detailed report of a finished release.
func (a *app) successMessage(label, summary, commit string) string {
	total := fmtDuration(int(time.Since(a.started).Seconds()))
	var b strings.Builder
	fmt.Fprintf(&b, "## %s %s is live\n", symOK, label)
	fmt.Fprintf(&b, "-# took %s \u00b7 commit %s%s\n\n", total, short(commit), a.actorLine())
	fmt.Fprintf(&b, "### Release\n%s Change: %s\n%s Live at: %s\n%s", symPtr, summary, symPtr, a.cfg.Base, runLink())
	b.WriteString("\n### Steps\n" + stepsBlock(a.steps))
	b.WriteString("-# A copy was saved, so `rollback` can put the previous version back.")
	return b.String()
}

// failureMessage explains what failed, why, what the live site looks like now, and the last log lines.
func (a *app) failureMessage(step string, err error) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s Publishing failed at: %s\n", symFail, step)
	fmt.Fprintf(&b, "-# after %s%s\n\n", fmtDuration(int(time.Since(a.started).Seconds())), a.actorLine())
	b.WriteString("### Reason\n" + firstLine(err.Error()) + "\n\n### Live site\n")
	switch {
	case a.rolledBack:
		b.WriteString("The new files were deployed, the checks failed, and the previous deployment was put back.\n")
	case a.deployed:
		b.WriteString("The new files WERE deployed and could not be put back automatically. Run `publish rollback` on the server.\n")
	default:
		b.WriteString("Unchanged, nothing was deployed.\n")
	}
	b.WriteString(runLink())
	if blk := stepsBlock(a.steps); blk != "" {
		b.WriteString("\n### Steps so far\n" + blk)
	}
	if a.tail != nil {
		if ls := a.tail.lines(8); len(ls) > 0 {
			b.WriteString("\n### Last log lines\n" + codeBlock(truncate(strings.Join(ls, "\n"), 700)))
		}
	}
	return b.String()
}

// publicMessage reports that the source reached the public repository.
func (a *app) publicMessage(version string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s Source for v%s is on the public repository\n", symOK, version)
	fmt.Fprintf(&b, "-# took %s%s\n\n", fmtDuration(int(time.Since(a.started).Seconds())), a.actorLine())
	fmt.Fprintf(&b, "### What was pushed\n%s One new commit and the tag `v%s`, on top of the existing history. Nothing was rewritten.\n", symPtr, version)
	fmt.Fprintf(&b, "%s Nothing private was included: no keys, secrets files or internal notes (checked before the push).\n%s", symPtr, runLink())
	b.WriteString("\n### Steps\n" + stepsBlock(a.steps))
	return b.String()
}
