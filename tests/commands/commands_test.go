package commands_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"encrypinv/internal/commands"
)

type result struct {
	code        int
	stdout, err string
}

func run(t *testing.T, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	env := &commands.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		Getenv: func(string) string { return "" },
	}
	code := commands.Run(context.Background(), args, env)
	return result{code, out.String(), errb.String()}
}

func TestExitCodes(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no args prints help", nil, commands.ExitOK},
		{"help flag", []string{"--help"}, commands.ExitOK},
		{"version", []string{"version"}, commands.ExitOK},
		{"version flag", []string{"--version"}, commands.ExitOK},
		{"unknown command", []string{"frobnicate"}, commands.ExitUsage},
		{"unknown flag", []string{"version", "--nope"}, commands.ExitUsage},
		{"stray argument", []string{"version", "extra"}, commands.ExitUsage},
		{"knowledge without subcommand", []string{"knowledge"}, commands.ExitUsage},
		{"knowledge unknown subcommand", []string{"knowledge", "wat"}, commands.ExitUsage},
		{"resolve known", []string{"knowledge", "resolve", "sha256"}, commands.ExitOK},
		{"resolve unknown is exit 1", []string{"knowledge", "resolve", "sha-2256"}, commands.ExitFindings},
		{"resolve missing name", []string{"knowledge", "resolve"}, commands.ExitUsage},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := run(t, c.args...); got.code != c.want {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", got.code, c.want, got.stdout, got.err)
			}
		})
	}
}

// Flags may come before, between or after positional arguments.
func TestFlagsInAnyPosition(t *testing.T) {
	for _, args := range [][]string{
		{"knowledge", "--json", "resolve", "sha256"},
		{"knowledge", "resolve", "--json", "sha256"},
		{"knowledge", "resolve", "sha256", "--json"},
	} {
		r := run(t, args...)
		if r.code != 0 {
			t.Fatalf("%v: exit %d: %s", args, r.code, r.err)
		}
		var v struct {
			Resolved bool `json:"resolved"`
		}
		if err := json.Unmarshal([]byte(r.stdout), &v); err != nil || !v.Resolved {
			t.Fatalf("%v: not JSON or not resolved: %v\n%s", args, err, r.stdout)
		}
	}
}

// Data goes to stdout and messages go to stderr, so pipes stay clean.
func TestStreams(t *testing.T) {
	r := run(t, "knowledge", "resolve", "nonsense", "--json")
	if !strings.Contains(r.stdout, `"resolved": false`) {
		t.Errorf("JSON answer for an unknown name should be on stdout: %q", r.stdout)
	}
	if !strings.Contains(r.err, "not guessed") {
		t.Errorf("explanation should be on stderr: %q", r.err)
	}
	r = run(t, "knowledge", "list")
	if r.err != "" {
		t.Errorf("a successful list wrote to stderr: %q", r.err)
	}
}

func TestVersionJSON(t *testing.T) {
	r := run(t, "version", "--json")
	var v struct{ Version, Go, OS, Arch string }
	if err := json.Unmarshal([]byte(r.stdout), &v); err != nil {
		t.Fatal(err)
	}
	if v.Version == "" || v.Go == "" || v.OS == "" || v.Arch == "" {
		t.Fatalf("incomplete version info: %+v", v)
	}
}

func TestInterruptedRunReturns130(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	env := &commands.Env{Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
	if code := commands.Run(ctx, []string{"knowledge", "list"}, env); code != commands.ExitInterrupt {
		t.Fatalf("exit %d, want 130", code)
	}
}

func TestListIsDeterministic(t *testing.T) {
	a, b := run(t, "knowledge", "list"), run(t, "knowledge", "list")
	if a.stdout != b.stdout || a.stdout == "" {
		t.Fatal("list output must be identical across runs and non-empty")
	}
}
