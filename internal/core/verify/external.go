package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sync"
	"time"

	"encrypinv/internal/core/finding"
)

// Defaults for External.
const (
	DefaultExternalTimeout   = 5 * time.Minute
	DefaultExternalMaxOutput = 1 << 20
)

// External runs the proof engine's own binary on one candidate function and
// accepts the result only if it is evidence that passes exactly the checks
// of a file read from an evidence directory: the binary is asked to write its
// evidence into a private directory, which is then loaded with Parse and
// matched against the bytes of the scanned file read BEFORE the run. A run
// that exits 0 but writes nothing usable proves nothing.
//
// It is never used unless a caller builds one with an explicit Binary; this
// package never looks one up. The scanned file is only read by the proof
// engine, never executed by this package. Caveat in docs/PROOF_INTEGRATION.md:
// the engine's Go front end loads the package with the Go tool chain, which
// can run build tooling (cgo) on the scanned repository; the child gets a
// restricted environment, but a user who turns this on is trusting that
// binary and that tool chain with the repository.
type External struct {
	// Binary is the path of the proof engine executable. It is made absolute
	// and used as is; PATH is not searched.
	Binary string
	// Timeout bounds one run (default DefaultExternalTimeout).
	Timeout time.Duration
	// MaxOutput bounds the bytes kept from stdout and from stderr each
	// (default DefaultExternalMaxOutput). A run that writes more is killed.
	MaxOutput int64
	// Env is the child's whole environment ("KEY=value"). The caller supplies
	// it because core code never reads the process environment. Restricting
	// overrides are appended (see Prove).
	Env []string
	// ExtraArgs are added after the fixed arguments (for example "--z3", path).
	// Flags that would redirect the evidence ("--evidence-dir") are refused.
	ExtraArgs []string
	// TempDir is where the private evidence directory is made ("" = system default).
	TempDir string
	// Options are the Parse and Match options (pins, digests, resolver).
	Options Options
}

// restrictEnv is appended to the child's environment: no tool chain download,
// no module proxy, no cgo.
var restrictEnv = []string{"GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=-mod=readonly", "CGO_ENABLED=0"}

// ErrNoProof means the run completed but produced no usable matching evidence.
var ErrNoProof = errors.New("the proof engine produced no valid evidence for this function")

// Prove asks the binary to prove f.Function in repoRoot/f.File. readFile gives
// the bytes of repo-relative paths (the same Reader the scan uses); the file is
// read before the run, so a file that changes during the run does not verify.
// It returns the verified record (External=true) or an error saying why not.
func (e External) Prove(ctx context.Context, repoRoot string, f finding.Finding, readFile Reader) (*Verified, error) {
	if e.Binary == "" {
		return nil, errors.New("no proof engine binary configured")
	}
	bin, err := filepath.Abs(e.Binary)
	if err != nil {
		return nil, fmt.Errorf("proof engine binary: %w", err)
	}
	if st, err := os.Stat(bin); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("proof engine binary %q is not a regular file", e.Binary)
	}
	for _, a := range e.ExtraArgs {
		switch {
		case a == "--evidence-dir" || a == "-evidence-dir" || hasPrefix(a, "--evidence-dir=") || hasPrefix(a, "-evidence-dir="):
			return nil, errors.New("ExtraArgs must not set --evidence-dir")
		case a == "--file" || a == "-file" || a == "--func" || a == "-func" || a == "--dir" || a == "-dir" ||
			hasPrefix(a, "--file=") || hasPrefix(a, "--func=") || hasPrefix(a, "--dir="):
			return nil, errors.New("ExtraArgs must not set --file, --func or --dir")
		}
	}
	if f.Status != finding.StatusResolved || f.Algorithm == "" || f.Function == "" || f.IsSignal() {
		return nil, errors.New("only a resolved algorithm finding with a function can be proved")
	}
	if msg := cleanRel(f.File); msg != "" {
		return nil, errors.New(msg)
	}
	if _, ok := LanguageOf(f.File); !ok {
		return nil, fmt.Errorf("no proof front end for %q files", path.Ext(f.File))
	}
	if repoRoot == "" || readFile == nil {
		return nil, errors.New("repository root and reader are required")
	}
	src, err := readFile(f.File)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", f.File, err)
	}
	// A function name that begins with "-" would be read as a flag.
	if f.Function[0] == '-' {
		return nil, errors.New("function name begins with '-'")
	}

	timeout, maxOut := e.Timeout, e.MaxOutput
	if timeout <= 0 {
		timeout = DefaultExternalTimeout
	}
	if maxOut <= 0 {
		maxOut = DefaultExternalMaxOutput
	}
	evDir, err := os.MkdirTemp(e.TempDir, "encryp-inv-evidence-")
	if err != nil {
		return nil, fmt.Errorf("making the evidence directory: %w", err)
	}
	defer os.RemoveAll(evDir)

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if repoRoot, err = filepath.Abs(repoRoot); err != nil {
		return nil, fmt.Errorf("repository root: %w", err)
	}
	abs := filepath.Join(repoRoot, filepath.FromSlash(f.File))
	args := []string{"prove", "--file", abs, "--func", f.Function, "--evidence-dir", evDir}
	args = append(args, e.ExtraArgs...)
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Dir = repoRoot
	cmd.Env = append(append([]string{}, e.Env...), restrictEnv...)
	cmd.WaitDelay = 2 * time.Second
	var overflow overflowFlag
	stdout := &cappedBuffer{max: maxOut, onOverflow: func() { overflow.set(); cancel() }}
	stderr := &cappedBuffer{max: maxOut, onOverflow: func() { overflow.set(); cancel() }}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	runErr := cmd.Run()
	switch {
	case overflow.get():
		return nil, fmt.Errorf("the proof engine wrote more than %d bytes of output and was stopped", maxOut)
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case runCtx.Err() == context.DeadlineExceeded:
		return nil, fmt.Errorf("the proof engine did not finish within %s and was stopped", timeout)
	case runErr != nil:
		return nil, fmt.Errorf("the proof engine failed: %v%s", runErr, firstLine(stderr.Bytes()))
	}

	ix, rejects, err := LoadDir(evDir, e.Options)
	if err != nil {
		return nil, err
	}
	// Siblings are read through the same reader, so the same rules apply.
	if v, why := Match(f, src, ix, readFile); v != nil {
		v.External = true
		return v, nil
	} else if ix.Len() == 0 && len(rejects) > 0 {
		return nil, fmt.Errorf("%w: its evidence was rejected (%s: %s)", ErrNoProof, rejects[0].File, rejects[0].Reason)
	} else {
		return nil, fmt.Errorf("%w: %s", ErrNoProof, why)
	}
}

func hasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }

func firstLine(b []byte) string {
	b = bytes.TrimSpace(b)
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[:i]
	}
	if len(b) == 0 {
		return ""
	}
	return " (" + clip(string(b)) + ")"
}

type overflowFlag struct {
	mu sync.Mutex
	v  bool
}

func (o *overflowFlag) set() { o.mu.Lock(); o.v = true; o.mu.Unlock() }
func (o *overflowFlag) get() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.v
}

// cappedBuffer keeps the first max bytes, drops the rest, and tells its owner
// once when it had to drop something.
type cappedBuffer struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	max        int64
	over       bool
	onOverflow func()
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	room := c.max - int64(c.buf.Len())
	if int64(len(p)) > room {
		if room > 0 {
			c.buf.Write(p[:room])
		}
		if !c.over {
			c.over = true
			if c.onOverflow != nil {
				c.onOverflow()
			}
		}
		return len(p), nil // swallow, so the child is not blocked before it is killed
	}
	c.buf.Write(p)
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}
