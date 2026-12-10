package utils

import "os"

// IsTerminal reports whether f is an interactive terminal.
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// ColorEnabled decides whether to emit colour. Colour is off when the stream is
// not a terminal, when NO_COLOR is set and non-empty, when TERM is "dumb", or
// when the user passed --no-color. getenv is injected so this stays testable.
func ColorEnabled(getenv func(string) string, isTTY, noColorFlag bool) bool {
	if noColorFlag || !isTTY {
		return false
	}
	if getenv("NO_COLOR") != "" {
		return false
	}
	return getenv("TERM") != "dumb"
}
