//go:build windows

package utils

import (
	"errors"
	"os"
	"os/exec"
)

// Relaunch runs exe in this terminal with the same arguments, waits for it and
// exits with its code. (Windows cannot replace a process with another; this
// one stays only as a wrapper until the new one ends.) It returns only if the
// new program could not be started.
func Relaunch(exe string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	err := cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.Exit(ee.ExitCode())
	}
	os.Exit(0)
	return nil
}
