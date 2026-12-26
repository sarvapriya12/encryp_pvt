package tui_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"encrypinv/internal/tui"
)

// updFake is a backend that can also update itself.
type updFake struct {
	*fake
	info     *tui.UpdateInfo
	applyErr error
	mu       sync.Mutex
	applied  int
}

func (u *updFake) CheckUpdate(context.Context) (*tui.UpdateInfo, error) { return u.info, nil }

func (u *updFake) ApplyUpdate(_ context.Context, _ tui.UpdateInfo, progress func(done, total int64)) error {
	u.mu.Lock()
	u.applied++
	u.mu.Unlock()
	progress(50, 100)
	progress(100, 100)
	return u.applyErr
}

// drive runs a command and feeds its messages back (not timer ticks), and says
// whether the program asked to quit.
func drive(m *tui.Model, cmd tea.Cmd) (quit bool) {
	if cmd == nil {
		return false
	}
	msg := cmd()
	switch v := msg.(type) {
	case tea.BatchMsg:
		for _, c := range v {
			quit = drive(m, c) || quit
		}
		return quit
	case tea.QuitMsg:
		return true
	}
	if strings.Contains(strings.ToLower(typeName(msg)), "tick") {
		return false
	}
	_, next := m.Update(msg)
	return drive(m, next)
}

func pressQ(m *tui.Model, k string) bool {
	_, cmd := m.Update(keyMsg(k))
	return drive(m, cmd)
}

func updModel(t *testing.T, info *tui.UpdateInfo, applyErr error) (*tui.Model, *updFake) {
	t.Helper()
	be := &updFake{fake: &fake{}, info: info, applyErr: applyErr}
	m, _ := newModel(t, be)
	_, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	return m, be
}

func required() *tui.UpdateInfo {
	return &tui.UpdateInfo{Current: "0.3.0", Version: "0.4.0", Summary: "Fixes and a new look.", Required: true, Size: 9 << 20}
}

func TestRequiredUpdateTakesOverTheScreenAndRestartsAfterInstalling(t *testing.T) {
	m, be := updModel(t, required(), nil)
	mustContain(t, m, "Find where cryptography") // the menu first
	if quit := drive(m, m.Init()); quit {
		t.Fatal("the check alone quit the app")
	}
	mustContain(t, m, "Update required", "0.3.0", "0.4.0", "9.0 MB", "Fixes and a new look.", "Update now", "Quit")
	if strings.Contains(screen(m), "History") {
		t.Error("the menu is still reachable behind a required update")
	}
	if !pressQ(m, "enter") {
		t.Fatal("after installing, the app should quit so that it can start again")
	}
	if be.applied != 1 || !m.Restart() {
		t.Errorf("applied %d times, restart = %v", be.applied, m.Restart())
	}
}

func TestRequiredUpdateCanOnlyBeAcceptedOrTheAppQuit(t *testing.T) {
	m, be := updModel(t, required(), nil)
	drive(m, m.Init())
	for _, k := range []string{"down", "x", "a", "1"} {
		if pressQ(m, k) {
			t.Fatalf("%q quit the app", k)
		}
	}
	mustContain(t, m, "Update required")
	if !pressQ(m, "esc") {
		t.Error("esc on a required update should quit the app, not skip it")
	}
	m2, _ := updModel(t, required(), nil)
	drive(m2, m2.Init())
	pressQ(m2, "right") // focus the second button
	if !pressQ(m2, "enter") {
		t.Error("Quit did not quit")
	}
	if be.applied != 0 {
		t.Error("nothing should be installed without accepting")
	}
}

func TestOptionalUpdateCanBePutOff(t *testing.T) {
	info := required()
	info.Required = false
	m, be := updModel(t, info, nil)
	drive(m, m.Init())
	mustContain(t, m, "Update available", "Later")
	if pressQ(m, "esc") {
		t.Fatal("esc on an optional update quit the app")
	}
	mustContain(t, m, "History", "Settings")
	if be.applied != 0 {
		t.Error("installed without being asked")
	}
}

func TestFailedUpdateShowsTheReasonAndLetsTheUserContinue(t *testing.T) {
	m, be := updModel(t, required(), errors.New("download failed: no route to host"))
	drive(m, m.Init())
	if pressQ(m, "enter") {
		t.Fatal("a failed update quit the app")
	}
	mustContain(t, m, "could not be installed", "no route to host", "Try again", "Continue without updating")
	if m.Restart() {
		t.Error("restart after a failed update")
	}
	pressQ(m, "enter") // try again
	if be.applied != 2 {
		t.Errorf("applied %d times, want 2", be.applied)
	}
	pressQ(m, "right")
	pressQ(m, "enter") // continue without updating
	mustContain(t, m, "History", "Settings")
}

func TestNoUpdateScreenWhenThereIsNothingNewOrNoUpdater(t *testing.T) {
	m, _ := updModel(t, nil, nil)
	drive(m, m.Init())
	mustContain(t, m, "History", "Settings")
	plain, _ := newModel(t, &fake{}) // a backend that cannot update
	if cmd := plain.Init(); cmd != nil {
		t.Error("a backend without Updater started a check")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out")
}

// collect runs a command and returns the messages it produces, except timer
// ticks, without touching the model.
func collect(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if b, ok := msg.(tea.BatchMsg); ok {
		var all []tea.Msg
		for _, c := range b {
			all = append(all, collect(c)...)
		}
		return all
	}
	if strings.Contains(strings.ToLower(typeName(msg)), "tick") {
		return nil
	}
	return []tea.Msg{msg}
}

func TestUpdateWaitsForARunningScan(t *testing.T) {
	be := &updFake{fake: &fake{block: make(chan struct{})}, info: required()}
	m, _ := newModel(t, be)
	_, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	toLinkScreen(m)
	typeText(m, "https://github.com/octo-org/payments-api")
	_, cmd := m.Update(keyMsg("enter"))
	// The scan runs on its own goroutine, as in the real program, but the model
	// is only ever touched from this one: the answers are applied after it ends.
	answers := make(chan []tea.Msg, 1)
	go func() { answers <- collect(cmd) }()
	waitFor(t, func() bool { return strings.Contains(screen(m), "Scanning") })
	_, _ = m.Update(m.Init()()) // the answer arrives while the scan runs
	if !strings.Contains(screen(m), "Scanning") || strings.Contains(screen(m), "Update required") {
		t.Fatalf("a running scan was interrupted:\n%s", screen(m))
	}
	_, _ = m.Update(keyMsg("esc")) // cancel the scan
	for _, msg := range <-answers {
		_, next := m.Update(msg)
		feed(m, next)
	}
	_, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 30}) // any later message shows the waiting update
	mustContain(t, m, "Update required")
}

func TestUpdateScreenIsExactlyTheWindowAtEverySize(t *testing.T) {
	withTrueColour(t)
	for _, sz := range [][2]int{{120, 40}, {80, 24}, {60, 20}, {40, 12}, {25, 6}} {
		for _, applyErr := range []error{nil, errors.New("download failed: connection reset")} {
			m, _ := updModel(t, required(), applyErr)
			_, _ = m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
			drive(m, m.Init())
			if p := exactProblem(m.View(), sz[0], sz[1]); p != "" {
				t.Errorf("update screen at %dx%d: %s", sz[0], sz[1], p)
			}
			if applyErr != nil {
				pressQ(m, "enter")
				if p := exactProblem(m.View(), sz[0], sz[1]); p != "" {
					t.Errorf("failed update screen at %dx%d: %s", sz[0], sz[1], p)
				}
			}
		}
	}
}

// fillRuns returns the length of the filled and the empty part of the progress
// bar on the scan screen.
func fillRuns(t *testing.T, view string) (filled, empty int) {
	t.Helper()
	ansi := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	lines := strings.Split(view, "\n")
	for i, l := range lines {
		if !strings.Contains(l, "Scan progress") || i+1 >= len(lines) {
			continue
		}
		var runs []int
		for _, part := range ansi.Split(lines[i+1], -1) {
			if n := strings.Count(part, "█"); n > 0 {
				runs = append(runs, n)
			}
		}
		switch len(runs) {
		case 1:
			return runs[0], 0 // all one colour: all filled or all empty
		case 2:
			return runs[0], runs[1]
		}
	}
	t.Fatalf("no progress bar on the screen:\n%s", view)
	return 0, 0
}

func TestScanProgressBarFillsWithTheFilesRead(t *testing.T) {
	withTrueColour(t)
	for _, tc := range []struct {
		counts [2]int
		label  string
	}{{[2]int{30, 100}, "30%"}, {[2]int{100, 100}, "finishing..."}, {[2]int{0, 0}, "preparing..."}} {
		be := &fake{block: make(chan struct{}), counts: tc.counts}
		m, _ := newModel(t, be)
		_, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
		toLinkScreen(m)
		typeText(m, "https://github.com/octo-org/payments-api")
		_, cmd := m.Update(keyMsg("enter"))
		answers := make(chan []tea.Msg, 1)
		go func() { answers <- collect(cmd) }()
		// the scan runs on its own goroutine; redraw until the screen shows its counts
		waitFor(t, func() bool {
			_, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
			return strings.Contains(screen(m), tc.label)
		})
		v := screen(m)
		if !strings.Contains(v, tc.label) {
			t.Errorf("%v: label %q missing:\n%s", tc.counts, tc.label, v)
		}
		filled, empty := fillRuns(t, v)
		total := filled + empty
		if empty == 0 && !(tc.counts[0] > 0 && tc.counts[0] >= tc.counts[1]) {
			filled = 0 // one colour only: here it is the empty track
		}
		if want := tc.counts[0] * total / max(tc.counts[1], 1); filled != want {
			t.Errorf("%v: %d of %d blocks filled, want %d", tc.counts, filled, total, want)
		}
		_, _ = m.Update(keyMsg("esc"))
		<-answers
	}
}

// A real scan reports its progress to the screen and ends at the whole.
func TestARealScanFillsTheProgressBar(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 30; i++ { // many files, so the scan's workers finish at the same moment
		name := filepath.Join(dir, fmt.Sprintf("f%02d.py", i))
		if err := os.WriteFile(name, []byte("import hashlib\nhashlib.md5(b'x')\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prog := &tui.Progress{}
	ctx := tui.WithProgress(context.Background(), prog)
	if _, err := (tui.CLI{}).Scan(ctx, dir, filepath.Join(t.TempDir(), "r")); err != nil {
		t.Fatal(err)
	}
	if frac, known := prog.Fraction(); !known || frac != 1 {
		t.Errorf("after the scan the bar is at %v (known %v), want full", frac, known)
	}
}
