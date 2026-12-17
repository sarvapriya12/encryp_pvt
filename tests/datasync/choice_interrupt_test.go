package datasync_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"encrypinv/internal/commands"
	"encrypinv/internal/datasync"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// On a real terminal Ctrl-C is a signal that cancels the context; nothing
// arrives on stdin. The prompt must return without waiting for a line.
func TestChoicePromptReturnsOnInterrupt(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	host := newPlainHost(t)
	host.publish(makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil))
	c := newCLI(t, datasync.EnvDataURL, host.URL)
	c.trust(pub)

	stdin, typing := io.Pipe() // nothing is ever typed
	defer typing.Close()
	var out bytes.Buffer
	errb := &lockedBuffer{}
	env := &commands.Env{
		Stdin: stdin, Stdout: &out, Stderr: errb,
		IsTTY: true, StdinTTY: true, StderrTTY: true,
		Version: "1.0.0",
		Getenv:  func(k string) string { return c.env[k] },
	}
	env2, rest := commands.ApplyGlobalFlags(env, []string{"knowledge", "resolve", "sha256"})
	ctx, interrupt := context.WithCancel(context.Background())
	defer interrupt()
	done := make(chan struct{})
	go func() {
		defer close(done)
		commands.Run(ctx, rest, env2)
	}()

	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(errb.String(), "[U]pdate now") {
		if time.Now().After(deadline) {
			t.Fatalf("the prompt never appeared: %q", errb.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	interrupt()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the command is still waiting for input 5s after the interrupt")
	}
	if strings.Contains(errb.String(), "installed") {
		t.Fatalf("an interrupted prompt must not install anything: %q", errb.String())
	}
}
