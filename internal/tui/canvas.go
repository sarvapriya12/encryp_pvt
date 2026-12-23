package tui

import (
	"fmt"
	"io"
	"strings"
)

// A terminal draws its own padding, and the few spare pixels when the window is
// not a whole number of cells, in its own background colour, so a dark screen
// gets a black frame. Windows Terminal lets a program set that default
// background (OSC 11) and put it back (OSC 111). PaintCanvas does that, only
// when it is sure the terminal is Windows Terminal: other terminals may not
// know the sequence and could keep the changed colour. The returned function
// restores the terminal's own colour; call it on every way out.
func PaintCanvas(w io.Writer, getenv func(string) string) (restore func()) {
	if getenv("WT_SESSION") == "" || getenv("NO_COLOR") != "" {
		return func() {}
	}
	rgb := strings.TrimPrefix(ColorBackground, "#")
	fmt.Fprintf(w, "\x1b]11;rgb:%s/%s/%s\x1b\\", rgb[0:2], rgb[2:4], rgb[4:6])
	return func() { fmt.Fprint(w, "\x1b]111\x1b\\") }
}
