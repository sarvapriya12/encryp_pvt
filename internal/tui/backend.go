package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"encrypinv/internal/commands"
	"encrypinv/internal/gitscan"
)

// Info is what the About and Settings screens show about the app and its data.
type Info struct {
	AppVersion  string
	DataVersion string
	DataSource  string
	Expires     string
	UpdateCheck string
	Available   string // newest data version already known to be waiting, if any
	Host        string
}

// Backend is everything the screens need from the engine. The real one runs
// the same commands as the command line; tests use a fake.
type Backend interface {
	// Scan scans folder and writes <base>.json and <base>.txt. It fills the
	// metrics of the returned run; the caller fills the identity and the times.
	Scan(ctx context.Context, folder, base string) (Run, error)
	// ScanLink clones a GitHub repository into a temporary folder of its own,
	// scans it, deletes the copy, and writes the same reports as Scan. It
	// returns an *AuthNeededError when the repository needs a login.
	ScanLink(ctx context.Context, req LinkRequest, base string, prog *Progress) (Run, error)
	Resync(ctx context.Context) (string, error)
	Info() Info
}

// CLI runs the real commands in this process.
type CLI struct {
	Version string
	// Dir is the app's own folder (settings, history, temporary clones). Empty means the default.
	Dir string
	// Cloner replaces the default one; tests use it.
	Cloner *gitscan.Cloner
}

func (c CLI) cloner() (*gitscan.Cloner, error) {
	if c.Cloner != nil {
		return c.Cloner, nil
	}
	dir := c.Dir
	if dir == "" {
		d, err := DefaultDir(os.Getenv)
		if err != nil {
			return nil, fmt.Errorf("cannot find a place for the temporary copy: %w", err)
		}
		dir = d
	}
	return gitscan.New(filepath.Join(dir, "clones")), nil
}

func (c CLI) ScanLink(ctx context.Context, req LinkRequest, base string, prog *Progress) (Run, error) {
	var r Run
	cl, err := c.cloner()
	if err != nil {
		return r, err
	}
	clone, err := cl.Fetch(ctx, req.URL, gitscan.Options{Token: req.Token, Progress: prog.Set})
	if err != nil {
		var ge *gitscan.Error
		switch {
		case ctx.Err() != nil || errors.Is(err, context.Canceled):
			return r, context.Canceled
		case errors.As(err, &ge) && (ge.Kind == gitscan.KindAuthRequired || ge.Kind == gitscan.KindAuthRejected):
			return r, &AuthNeededError{Rejected: ge.Kind == gitscan.KindAuthRejected, Msg: ge.Msg}
		}
		return r, err
	}
	defer clone.Remove()
	prog.Set("Scanning")
	r, err = c.Scan(ctx, clone.Dir, base)
	if err != nil {
		// the scanner names the temporary folder; show the repository instead
		return r, errors.New(strings.ReplaceAll(err.Error(), clone.Dir, clone.Repo.Display()))
	}
	return r, nil
}

func (c CLI) env(out, errb *bytes.Buffer) *commands.Env {
	return &commands.Env{Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Getenv: os.Getenv, Version: c.Version}
}

var filesRe = regexp.MustCompile(`files: (\d+) seen, (\d+) read`)

func (c CLI) Scan(ctx context.Context, folder, base string) (Run, error) {
	var r Run
	if err := os.MkdirAll(filepath.Dir(base), 0o755); err != nil {
		return r, fmt.Errorf("cannot create the report folder: %w", err)
	}
	var out, errb bytes.Buffer
	args := []string{"scan", folder, "--format", "json", "--output", base + ".json", "--text-report", base + ".txt", "--csv-report", base + ".csv", "--md-report", base + ".md", "--stats"}
	env := c.env(&out, &errb)
	env.Progress = ProgressFrom(ctx).SetCount
	code := commands.Run(ctx, args, env)
	if ctx.Err() != nil || code == commands.ExitInterrupt {
		removeQuiet(base+".json", base+".txt", base+".csv", base+".md")
		return r, context.Canceled
	}
	if code != commands.ExitOK && code != commands.ExitFindings {
		removeQuiet(base+".json", base+".txt", base+".csv", base+".md")
		return r, fmt.Errorf("%s", lastLines(errb.String(), 3))
	}
	r.JSONPath, r.TextPath, r.CSVPath, r.MDPath = base+".json", base+".txt", base+".csv", base+".md"
	if m := filesRe.FindStringSubmatch(errb.String()); m != nil {
		r.FilesRead, _ = strconv.Atoi(m[2])
	}
	if err := countReport(&r); err != nil {
		return r, fmt.Errorf("the report was written but could not be read back: %w", err)
	}
	return r, nil
}

// countReport reads the JSON report once and fills the counts.
func countReport(r *Run) error {
	f, err := os.Open(r.JSONPath)
	if err != nil {
		return err
	}
	defer f.Close()
	var doc struct {
		Findings []struct {
			Rule string `json:"rule"`
		} `json:"findings"`
		Leads []json.RawMessage `json:"leads"`
	}
	if err := json.NewDecoder(f).Decode(&doc); err != nil {
		return err
	}
	for _, x := range doc.Findings {
		if strings.HasPrefix(x.Rule, "mention.") {
			r.Mentions++
		} else {
			r.Real++
		}
	}
	r.Total, r.Leads = len(doc.Findings), len(doc.Leads)
	return nil
}

func (c CLI) Resync(ctx context.Context) (string, error) {
	var out, errb bytes.Buffer
	code := commands.Run(ctx, []string{"data", "update"}, c.env(&out, &errb))
	msg := strings.TrimSpace(out.String() + "\n" + errb.String())
	if ctx.Err() != nil {
		return "", context.Canceled
	}
	if code != commands.ExitOK {
		return "", fmt.Errorf("%s", lastLines(msg, 3))
	}
	return lastLines(msg, 3), nil
}

func (c CLI) Info() Info {
	in := Info{AppVersion: c.Version}
	if in.AppVersion == "" {
		in.AppVersion = "dev"
	}
	var out, errb bytes.Buffer
	if commands.Run(context.Background(), []string{"data", "status", "--json"}, c.env(&out, &errb)) != commands.ExitOK {
		return in
	}
	var st struct {
		Source      string `json:"source"`
		Version     string `json:"version"`
		ExpiresAt   string `json:"expires_at"`
		UpdateCheck string `json:"update_check"`
		BaseURL     string `json:"base_url"`
		Available   *struct {
			Version string `json:"version"`
		} `json:"update_available"`
	}
	if json.Unmarshal(out.Bytes(), &st) != nil {
		return in
	}
	in.DataVersion, in.DataSource, in.UpdateCheck, in.Host = st.Version, st.Source, st.UpdateCheck, st.BaseURL
	if t, err := time.Parse(time.RFC3339, st.ExpiresAt); err == nil {
		in.Expires = t.Format("2006-01-02")
	}
	if st.Available != nil {
		in.Available = st.Available.Version
	}
	return in
}

func removeQuiet(paths ...string) {
	for _, p := range paths {
		_ = os.Remove(p)
	}
}

func lastLines(s string, n int) string {
	var keep []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			keep = append(keep, l)
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	if len(keep) == 0 {
		return "no details were given"
	}
	return strings.Join(keep, "\n")
}
