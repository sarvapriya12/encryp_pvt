// Package commands defines the CLI: the command table, flag parsing, output,
// and the mapping from errors to exit codes. It contains no business logic;
// that lives in internal/core, which knows nothing about flags or stdout.
package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Exit codes. CI must be able to tell "found problems" from "the tool broke".
const (
	ExitOK        = 0
	ExitFindings  = 1   // findings at or above the failure threshold, or no match for a lookup
	ExitUsage     = 2   // bad flags, bad arguments, bad configuration
	ExitRuntime   = 3   // I/O or internal failure
	ExitInterrupt = 130 // Ctrl-C
)

// Env is everything a command may touch outside its own arguments. Tests build
// one with buffers; main builds one from the real process.
type Env struct {
	Stdin     io.Reader
	Stdout    io.Writer // reports and data
	Stderr    io.Writer // logs, progress, errors
	Getenv    func(string) string
	Version   string // set at build time; may be empty
	IsTTY     bool   // stdout is a terminal
	StdinTTY  bool   // stdin is a terminal
	StderrTTY bool   // stderr is a terminal
	// Progress, when set, receives the progress of a scan (steps done, total).
	// It is called from several goroutines at once.
	Progress func(done, total int)
}

// Command is one entry in the table.
type Command struct {
	Name    string
	Summary string
	Usage   string
	Run     func(ctx context.Context, env *Env, args []string) error
}

// UsageError means the user invoked the tool wrongly.
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

// FindingsError means the command worked and the result should fail a CI run.
type FindingsError struct{ Msg string }

func (e *FindingsError) Error() string { return e.Msg }

func usageErrorf(format string, a ...any) error {
	return &UsageError{Msg: fmt.Sprintf(format, a...)}
}

// table lists the commands. Order here is the order in help output.
func table() []Command {
	return []Command{versionCommand(), knowledgeCommand(), scanCommand(), unresolvedCommand(), filesCommand(), scoreCommand(), feedbackCommand(), dataCommand(), completionCommand()}
}

// Run executes the CLI and returns the process exit code. It never calls
// os.Exit, so tests can drive it directly.
func Run(ctx context.Context, args []string, env *Env) int {
	cmds := table()
	env, args = ApplyGlobalFlags(env, args) // strips --offline (stage 11)
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		if len(args) > 1 && args[0] == "help" {
			for _, c := range cmds {
				if c.Name == args[1] {
					fmt.Fprintln(env.Stdout, c.Usage)
					return ExitOK
				}
			}
			fmt.Fprintf(env.Stderr, "error: unknown command %q\n", args[1])
			return ExitUsage
		}
		fmt.Fprint(env.Stdout, helpText(cmds))
		return ExitOK
	}
	if args[0] == "--version" {
		args = []string{"version"}
	}
	for _, c := range cmds {
		if c.Name != args[0] {
			continue
		}
		finish := func() {}
		if !writesMachineStdout(c.Name, args[1:]) {
			finish = StartUpdateNotice(ctx, env, c.Name) // background, at most once a day, TTY only (stage 11)
		}
		err := c.Run(ctx, env, args[1:])
		finish()
		return exitCode(ctx, env, err)
	}
	fmt.Fprintf(env.Stderr, "error: unknown command %q\n\n%s", args[0], helpText(cmds))
	return ExitUsage
}

func exitCode(ctx context.Context, env *Env, err error) int {
	if err == nil {
		if ctx.Err() != nil {
			return ExitInterrupt
		}
		return ExitOK
	}
	if errors.Is(err, flagHelp) {
		return ExitOK
	}
	if ctx.Err() != nil {
		fmt.Fprintln(env.Stderr, "interrupted")
		return ExitInterrupt
	}
	var u *UsageError
	var f *FindingsError
	switch {
	case errors.As(err, &u):
		fmt.Fprintf(env.Stderr, "error: %s\n", u.Msg)
		return ExitUsage
	case errors.As(err, &f):
		if f.Msg != "" {
			fmt.Fprintln(env.Stderr, f.Msg)
		}
		return ExitFindings
	default:
		fmt.Fprintf(env.Stderr, "error: %v\n", err)
		return ExitRuntime
	}
}

func helpText(cmds []Command) string {
	var b strings.Builder
	b.WriteString("encrypp-inv: cryptographic inventory scanner (reports where cryptography is used)\n\n")
	b.WriteString("Usage:\n  encrypp-inv <command> [flags]\n\nCommands:\n")
	for _, c := range cmds {
		fmt.Fprintf(&b, "  %-12s %s\n", c.Name, c.Summary)
	}
	b.WriteString("\nGlobal flags:\n")
	b.WriteString("  --no-color   disable ANSI colour output (same as NO_COLOR=1)\n")
	b.WriteString("  --offline    make no network request (data update is refused, the update notice is off)\n")
	b.WriteString("\nRun 'encrypp-inv help <command>' for details.\n\n")
	b.WriteString("Exit codes: 0 ok, 1 findings or no match, 2 usage error, 3 runtime error, 130 interrupted.\n")
	return b.String()
}
