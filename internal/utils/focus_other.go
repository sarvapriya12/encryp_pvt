//go:build !windows

package utils

// WindowFocused is only answered natively on Windows; elsewhere the terminal
// reports focus itself (known is false).
func WindowFocused() (focused, known bool) { return false, false }
