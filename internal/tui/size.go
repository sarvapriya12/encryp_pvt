package tui

import (
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/term"
)

// Bubble Tea reports a resized window by itself on Linux and macOS (a signal),
// but not on Windows, where the app would stay at the size it started with.
// WatchSize looks at the size a few times a second on every system and sends a
// WindowSizeMsg whenever it changed, so the screen always matches the window.

// SizeEvery is how often the window size is looked at.
var SizeEvery = frameEvery

// FileSize is the size of the terminal f is attached to.
func FileSize(f *os.File) func() (int, int, error) {
	return func() (int, int, error) { return term.GetSize(int(f.Fd())) }
}

// WatchSize calls send with the size once, then again each time it changes,
// until done is closed. A size it cannot read is skipped.
func WatchSize(send func(tea.Msg), size func() (int, int, error), every time.Duration, done <-chan struct{}) {
	var lw, lh int
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if w, h, err := size(); err == nil && w > 0 && h > 0 && (w != lw || h != lh) {
			lw, lh = w, h
			send(tea.WindowSizeMsg{Width: w, Height: h})
		}
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
}
