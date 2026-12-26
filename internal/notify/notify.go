// Package notify shows a desktop notification, for the one question "tell me
// when a long scan is done". It uses what the system already has (a PowerShell
// toast on Windows, osascript on macOS, notify-send on Linux), sends nothing
// over the network, and passes the text through the environment, never inside
// a script, so no text can be mistaken for code.
package notify

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"unicode"
)

// ErrUnavailable means this system has no way to show a notification.
var ErrUnavailable = errors.New("no desktop notification is available on this system")

// Notifier shows one notification.
type Notifier interface {
	Notify(ctx context.Context, title, body string) error
}

// System is the notifier of the running operating system.
func System() Notifier { return system{} }

type system struct{}

// Environment variable names that carry the text to the helper program.
const (
	envTitle = "ENCRYPP_NOTIFY_TITLE"
	envBody  = "ENCRYPP_NOTIFY_BODY"
)

// Clean keeps control characters out of a notification and bounds its length.
func Clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit-1]) + "…"
	}
	return s
}

func run(ctx context.Context, cmd *exec.Cmd, title, body string) error {
	cmd.Env = append(os.Environ(), envTitle+"="+title, envBody+"="+body)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	return cmd.Run()
}
