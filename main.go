// Command encrypp-inv is the cryptographic inventory tool. main is deliberately
// tiny: it wires the real process into commands.Run and exits with its result.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"encrypinv/internal/commands"
	"encrypinv/internal/utils"
)

// version is stamped at build time: -ldflags "-X main.version=1.2.3".
var version = ""

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	env := &commands.Env{
		Stdin:     os.Stdin,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
		Getenv:    os.Getenv,
		Version:   version,
		IsTTY:     utils.IsTerminal(os.Stdout),
		StdinTTY:  utils.IsTerminal(os.Stdin),
		StderrTTY: utils.IsTerminal(os.Stderr),
	}
	code := commands.Run(ctx, os.Args[1:], env)
	stop()
	os.Exit(code)
}
