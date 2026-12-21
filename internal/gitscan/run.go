package gitscan

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

// capBuffer keeps the first n bytes written and drops the rest, so a hostile
// server cannot make the app hold unlimited output.
type capBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		c.buf.Write(p[:room])
	}
	return len(p), nil
}

// gitOut is what one git process produced.
type gitOut struct {
	Stdout, Stderr string
	Code           int // exit code; -1 when the process did not run or was killed
}

// runGit runs git with an argument list (never a shell) and the given
// environment. stdin may be empty. The process is killed, with its children,
// when ctx ends.
func runGit(ctx context.Context, gitPath, dir string, env []string, stdin string, args []string) (gitOut, error) {
	cmd := exec.CommandContext(ctx, gitPath, args...)
	cmd.Dir = dir
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	so, se := &capBuffer{max: stdoutKept}, &capBuffer{max: stderrKept}
	cmd.Stdout, cmd.Stderr = so, se
	prepare(cmd)
	cmd.WaitDelay = killGrace
	err := cmd.Run()
	out := gitOut{Stdout: so.buf.String(), Stderr: se.buf.String(), Code: -1}
	if cmd.ProcessState != nil {
		out.Code = cmd.ProcessState.ExitCode()
	}
	var ee *exec.ExitError
	if err != nil && errors.As(err, &ee) {
		return out, nil // a non-zero exit is a result, not a failure to run
	}
	return out, err
}

// baseEnv is the environment a git process gets: the user's own, without any
// GIT_ variable (so nothing can redirect git), plus the fixed safe settings.
func baseEnv(keepSystemConfig bool) []string {
	var env []string
	for _, kv := range os.Environ() {
		name := kv
		if i := strings.IndexByte(kv, '='); i > 0 {
			name = kv[:i]
		}
		up := strings.ToUpper(name)
		if strings.HasPrefix(up, "GIT_") || up == "GCM_INTERACTIVE" || up == "LC_ALL" || up == "LANGUAGE" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"GIT_TERMINAL_PROMPT=0",
		"GCM_INTERACTIVE=never",
		"GIT_LFS_SKIP_SMUDGE=1",
		"LC_ALL=C",
	)
	if !keepSystemConfig {
		env = append(env, "GIT_CONFIG_NOSYSTEM=1")
	}
	return env
}

// sleepCtx waits for d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
