package tui

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// Notifier shows a desktop notification (internal/notify.System is the real one).
type Notifier interface {
	Notify(ctx context.Context, title, body string) error
}

// SetNotifier turns on desktop notifications for finished scans. Without one
// (tests, scripts) the app never shows any.
func (m *Model) SetNotifier(n Notifier) { m.notifier = n }

type noticeMsg struct{}

// scanNotice is the command that tells the user a scan has ended, or nil. It
// exists only when all of these hold: a notifier is set, the user did not turn
// the option off, the app's window is not the one in front (so a user who is
// looking at the screen is not disturbed), and the scan was not cancelled by
// the user.
func (m *Model) scanNotice(r Run) tea.Cmd {
	if m.notifier == nil || m.set.NotifyOff || m.focused || r.Status == "cancelled" {
		return nil
	}
	name := r.Folder
	if r.Kind == "" {
		name = filepath.Base(r.Folder)
	}
	title, body := "Encrypp: scan complete", fmt.Sprintf("%s: %d findings in %d files", name, r.Total, r.FilesRead)
	if r.Status == "failed" {
		title, body = "Encrypp: scan stopped", name+": "+firstLine(r.Error)
	}
	n := m.notifier
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), noticeGrace)
		defer cancel()
		_ = n.Notify(ctx, title, body) // a notification that cannot be shown is not an error worth a screen
		return noticeMsg{}
	}
}

func firstLine(s string) string {
	for i, r := range s {
		if r == '\n' || r == '\r' {
			return s[:i]
		}
	}
	return s
}

// FocusEvery is how often the window focus is looked at where the system can be
// asked (Windows).
var FocusEvery = frameEvery * 3

// WatchFocus calls send with tea.FocusMsg or tea.BlurMsg each time the answer
// of query changes, until done is closed. When query cannot tell (known is
// false) it stops at once and the terminal's own focus reports are used.
func WatchFocus(send func(tea.Msg), query func() (focused, known bool), every time.Duration, done <-chan struct{}) {
	last := -1
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		f, known := query()
		if !known {
			return
		}
		state := 0
		if f {
			state = 1
		}
		if state != last {
			last = state
			if f {
				send(tea.FocusMsg{})
			} else {
				send(tea.BlurMsg{})
			}
		}
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
}
