package tui_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"encrypinv/internal/tui"
)

type recorder struct {
	mu   sync.Mutex
	sent [][2]string
}

func (r *recorder) Notify(_ context.Context, title, body string) error {
	r.mu.Lock()
	r.sent = append(r.sent, [2]string{title, body})
	r.mu.Unlock()
	return nil
}

func (r *recorder) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.sent) }

// finishLinkScan runs a GitHub-link scan to its end through the screens.
func finishLinkScan(t *testing.T, m *tui.Model) {
	t.Helper()
	toLinkScreen(m)
	typeText(m, "https://github.com/octo-org/payments-api")
	press(m, "enter")
	mustContain(t, m, "Scan complete")
}

func TestNotifiesWhenAScanEndsAndTheWindowIsNotInFront(t *testing.T) {
	m, _ := newModel(t, &fake{})
	rec := &recorder{}
	m.SetNotifier(rec)
	_, _ = m.Update(tea.BlurMsg{})
	finishLinkScan(t, m)
	if rec.count() != 1 {
		t.Fatalf("%d notifications, want 1", rec.count())
	}
	got := rec.sent[0]
	if !strings.Contains(got[0], "scan complete") || !strings.Contains(got[1], "octo-org/payments-api") || !strings.Contains(got[1], "findings") {
		t.Errorf("notification = %q", got)
	}
}

func TestNoNotificationWhileTheUserIsLookingAtTheApp(t *testing.T) {
	m, _ := newModel(t, &fake{})
	rec := &recorder{}
	m.SetNotifier(rec)
	finishLinkScan(t, m) // never blurred: assumed to be in front
	if rec.count() != 0 {
		t.Errorf("%d notifications while focused", rec.count())
	}
	m2, _ := newModel(t, &fake{})
	rec2 := &recorder{}
	m2.SetNotifier(rec2)
	_, _ = m2.Update(tea.BlurMsg{})
	_, _ = m2.Update(tea.FocusMsg{}) // came back before the end
	finishLinkScan(t, m2)
	if rec2.count() != 0 {
		t.Errorf("%d notifications after the window came back to the front", rec2.count())
	}
}

func TestNoNotificationWhenTheOptionIsOffOrThereIsNoNotifier(t *testing.T) {
	m, st := newModel(t, &fake{})
	if err := st.SaveSettings(tui.Settings{ReportDir: t.TempDir(), NotifyOff: true}); err != nil {
		t.Fatal(err)
	}
	m = tui.New(&fake{}, st, time.Now)
	_, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	rec := &recorder{}
	m.SetNotifier(rec)
	_, _ = m.Update(tea.BlurMsg{})
	finishLinkScan(t, m)
	if rec.count() != 0 {
		t.Errorf("%d notifications with the option off", rec.count())
	}
	m3, _ := newModel(t, &fake{}) // no notifier set at all
	_, _ = m3.Update(tea.BlurMsg{})
	finishLinkScan(t, m3) // must simply work
}

func TestACancelledScanIsNotAnnounced(t *testing.T) {
	m, _, _, stop := runningModel(t, 100, 30)
	rec := &recorder{}
	m.SetNotifier(rec)
	_, _ = m.Update(tea.BlurMsg{})
	stop()
	time.Sleep(50 * time.Millisecond)
	if rec.count() != 0 {
		t.Errorf("%d notifications for a scan the user cancelled", rec.count())
	}
}

func TestSettingsHasTheNotificationOptionAndKeepsIt(t *testing.T) {
	m, st := newModel(t, &fake{})
	press(m, "down", "down", "down", "enter") // Settings
	mustContain(t, m, "Notify when a scan finishes", "On")
	press(m, "down", "down", "enter")
	mustContain(t, m, "Notify when a scan finishes", "Off")
	if !st.Settings().NotifyOff {
		t.Error("the choice was not saved")
	}
	press(m, "enter")
	mustContain(t, m, "On")
	if st.Settings().NotifyOff {
		t.Error("turning it back on was not saved")
	}
}

func TestWatchFocusReportsChangesAndStopsWhenItCannotTell(t *testing.T) {
	var mu sync.Mutex
	state, known := true, true
	query := func() (bool, bool) { mu.Lock(); defer mu.Unlock(); return state, known }
	got := make(chan tea.Msg, 16)
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() { tui.WatchFocus(func(m tea.Msg) { got <- m }, query, time.Millisecond, done); close(finished) }()
	expect := func(want tea.Msg) {
		t.Helper()
		select {
		case m := <-got:
			if m != want {
				t.Fatalf("got %T, want %T", m, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("no %T", want)
		}
	}
	expect(tea.FocusMsg{})
	mu.Lock()
	state = false
	mu.Unlock()
	expect(tea.BlurMsg{})
	mu.Lock()
	state = true
	mu.Unlock()
	expect(tea.FocusMsg{})
	time.Sleep(20 * time.Millisecond)
	select {
	case m := <-got:
		t.Fatalf("a message without a change: %T", m)
	default:
	}
	mu.Lock()
	known = false
	mu.Unlock()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("did not stop when the system could not tell")
	}
	close(done)
}
