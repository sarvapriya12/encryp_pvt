//go:build !windows

package utils

import (
	"os"
	"syscall"
)

// Relaunch replaces this process with exe (the same terminal, the same
// arguments). It returns only if that failed.
func Relaunch(exe string, args []string) error {
	return syscall.Exec(exe, append([]string{exe}, args...), os.Environ())
}
