package tui_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"encrypinv/internal/tui"
	"encrypinv/internal/tui/cat"
)

// withTrueColour makes the style library write RGB colour codes, as a modern
// terminal gets them, for the rest of the test.
func withTrueColour(t *testing.T) {
	t.Helper()
	old := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.TrueColor)
	t.Cleanup(func() { lipgloss.SetColorProfile(old) })
}

// rgb writes colour code parts as the terminal receives them: 38 is the
// foreground, 48 the background.
func rgb(layer int, hex string) string {
	var r, g, b int
	fmt.Sscanf(strings.TrimPrefix(hex, "#"), "%02x%02x%02x", &r, &g, &b)
	return fmt.Sprintf("%d;2;%d;%d;%d", layer, r, g, b)
}

// The approved tokens live in docs/design/final-ui/theme.json; the code must say the same.
func TestPaletteMatchesTheApprovedTheme(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "design", "final-ui", "theme.json"))
	if err != nil {
		t.Fatal(err)
	}
	var th map[string]any
	if err := json.Unmarshal(b, &th); err != nil {
		t.Fatal(err)
	}
	for key, got := range map[string]string{
		"background": tui.ColorBackground, "raisedBackground": tui.ColorRaised, "progressTrack": tui.ColorTrack,
		"divider": tui.ColorDivider, "text": tui.ColorText, "mutedText": tui.ColorMuted,
		"primaryAction": tui.ColorPrimary, "primaryActionText": tui.ColorPrimaryText,
		"brandAndHighlight": tui.ColorBrand, "selectedSurface": tui.ColorSelected,
		"repositoryRecognized": tui.ColorRecognized, "progressFill": tui.ColorProgressFill, "catForeground": tui.ColorCat,
	} {
		if want, _ := th[key].(string); !strings.EqualFold(got, want) {
			t.Errorf("%s = %s, the approved theme says %s", key, got, want)
		}
	}
	if th["catMode"] != "block" || th["catFps"].(float64) != cat.FPS || th["verbIntervalMs"].(float64) != float64(tui.VerbEvery.Milliseconds()) {
		t.Errorf("cat mode, frame rate or verb interval differ from the theme: %v", th)
	}
	verbs, _ := th["verbs"].([]any)
	if len(verbs) != len(tui.Verbs) {
		t.Fatalf("%d verbs, theme has %d", len(tui.Verbs), len(verbs))
	}
	for i, v := range verbs {
		if tui.Verbs[i] != v.(string) {
			t.Errorf("verb %d = %q, theme has %q", i, tui.Verbs[i], v)
		}
	}
}

func TestScreensUseTheApprovedColours(t *testing.T) {
	withTrueColour(t)
	m, _ := newModel(t, &fake{})
	menu := screen(m)
	for _, want := range []string{
		rgb(48, "#171717"), // canvas
		rgb(48, "#1D1D1C"), // header and footer
		rgb(48, "#1E2947"), // the selected line
		rgb(38, "#6E93FF"), // brand and selection
		rgb(38, "#F0EFE3"), // text
		rgb(38, "#A3A39A"), // muted text
	} {
		if !strings.Contains(menu, want) {
			t.Errorf("main menu lacks colour code %s", want)
		}
	}

	toLinkScreen(m)
	typeText(m, "https://github.com/octo-org/payments-api")
	link := screen(m)
	for _, want := range []string{
		rgb(48, "#92A9D8"), // the main button fill
		rgb(38, "#171717"), // its label
		rgb(38, "#85C9A5"), // "Repository URL recognized"
	} {
		if !strings.Contains(link, want) {
			t.Errorf("link screen lacks colour code %s", want)
		}
	}
	if strings.Contains(link, rgb(48, "#92A9D8")+"m [ Scan repository") && !strings.Contains(link, "[ Scan repository ]") {
		t.Error("the main button is not drawn as [ Scan repository ]")
	}

	press(m, "ctrl+u")
	typeText(m, "https://gitlab.com/o/r")
	if bad := screen(m); strings.Contains(bad, rgb(38, "#85C9A5")) {
		t.Error("a link that is not accepted is drawn in the recognised green")
	}
}

func TestVerbsAreTheFiveApprovedStrings(t *testing.T) {
	want := []string{"Ciphering...     ", "Fingerprinting...", "Unsealing...     ", "Handshaking...   ", "Nonce-hunting... "}
	if len(tui.Verbs) != 5 {
		t.Fatalf("%d verbs", len(tui.Verbs))
	}
	for i, w := range want {
		if tui.Verbs[i] != w || len(tui.Verbs[i]) != 17 {
			t.Errorf("verb %d = %q (%d columns)", i, tui.Verbs[i], len(tui.Verbs[i]))
		}
	}
	if tui.VerbEvery != 1600*time.Millisecond {
		t.Errorf("verbs change every %v, want 1.6 s", tui.VerbEvery)
	}
	for _, c := range []struct {
		at   time.Duration
		want int
	}{{0, 0}, {1599 * time.Millisecond, 0}, {1600 * time.Millisecond, 1}, {3200 * time.Millisecond, 2}, {4800 * time.Millisecond, 3},
		{6400 * time.Millisecond, 4}, {8000 * time.Millisecond, 0}, {9600 * time.Millisecond, 1}} {
		if got := tui.VerbAt(c.at); got != want[c.want] {
			t.Errorf("after %v the label is %q, want %q", c.at, got, want[c.want])
		}
	}
}

// clock is a clock the test moves by hand.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Set(d time.Duration) {
	c.mu.Lock()
	c.now = time.Date(2026, 12, 21, 6, 28, 47, 0, time.UTC).Add(d)
	c.mu.Unlock()
}

// runningModel starts a link scan that blocks, on a terminal of the given size.
func runningModel(t *testing.T, w, h int) (*tui.Model, *clock, *fake, func()) {
	t.Helper()
	be := &fake{block: make(chan struct{})}
	st := &tui.Store{Dir: filepath.Join(t.TempDir(), "state")}
	if err := st.SaveSettings(tui.Settings{ReportDir: filepath.Join(t.TempDir(), "reports")}); err != nil {
		t.Fatal(err)
	}
	ck := &clock{}
	ck.Set(0)
	m := tui.New(be, st, ck.Now)
	_, _ = m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	toLinkScreen(m)
	typeText(m, "https://github.com/octo-org/payments-api/tree/main")
	_, cmd := m.Update(keyMsg("enter"))
	done := make(chan struct{})
	go func() { feed(m, cmd); close(done) }()
	time.Sleep(50 * time.Millisecond)
	stop := func() {
		_, _ = m.Update(keyMsg("esc"))
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("the scan did not stop")
		}
	}
	return m, ck, be, stop
}

func lineWith(screen, needle string) (string, bool) {
	for _, l := range strings.Split(screen, "\n") {
		if strings.Contains(l, needle) {
			return l, true
		}
	}
	return "", false
}

func TestScanButtonRotatesInPlaceAndNothingMoves(t *testing.T) {
	m, ck, _, stop := runningModel(t, 120, 40)
	defer stop()
	slot := -1
	for i := 0; i < 11; i++ { // two full turns and a bit
		at := time.Duration(i) * 1600 * time.Millisecond
		ck.Set(at + 200*time.Millisecond)
		v := screen(m)
		verb := tui.VerbAt(at)
		line, ok := lineWith(v, "Cancel")
		if !ok || !strings.Contains(line, " "+verb+" ") {
			t.Fatalf("at %v the button row is %q, want it to show %q", at, line, verb)
		}
		if strings.Count(v, verb) != 1 {
			t.Errorf("at %v the label %q is on screen %d times, want once", at, verb, strings.Count(v, verb))
		}
		for _, other := range tui.Verbs {
			if other != verb && strings.Contains(v, other) {
				t.Errorf("at %v the label %q is on screen next to %q", at, other, verb)
			}
		}
		if strings.Contains(line, "[") {
			t.Errorf("the running button must not be wrapped in brackets: %q", line)
		}
		if i == 0 {
			slot = strings.Index(line, "Cancel")
		} else if got := strings.Index(line, "Cancel"); got != slot {
			t.Errorf("at %v Cancel moved from column %d to %d", at, slot, got)
		}
		// the label is shown nowhere above the button row (not near the cat)
		for _, l := range strings.Split(v, "\n") {
			if l == line {
				break
			}
			if strings.Contains(l, strings.TrimSpace(verb)) {
				t.Errorf("at %v the label appears above the button: %q", at, l)
			}
		}
	}
}

func TestCatAnimatesAtElevenPointSevenFramesPerSecond(t *testing.T) {
	m, ck, _, stop := runningModel(t, 120, 40)
	defer stop()
	cols := cat.FitColumns(120-34-4, 40-9)
	frames := cat.Frames(cols)
	idx := func(ms int) int { return int(float64(ms) / 1000 * cat.FPS) }
	for _, ms := range []int{0, 84, 85, 86, 170, 171, 500, 1000, 2222, 2223, 2300, 5000} {
		ck.Set(time.Duration(ms) * time.Millisecond)
		v := screen(m)
		want := frames[idx(ms)%len(frames)]
		for _, l := range strings.Split(want, "\n") {
			if !strings.Contains(v, strings.TrimRight(l, " ")) {
				t.Fatalf("at %d ms the screen does not show line %q of frame %d", ms, l, idx(ms)%len(frames))
			}
		}
	}
	before, after := 85.0, 86.0
	if int(before/1000*cat.FPS) != 0 || int(after/1000*cat.FPS) != 1 {
		t.Error("the frame boundary is not at 85.47 ms")
	}
}

func TestEveryScreenFitsEveryTerminalSize(t *testing.T) {
	for _, sz := range [][2]int{{120, 40}, {100, 32}, {80, 24}, {60, 20}} {
		w, h := sz[0], sz[1]
		check := func(name string, m *tui.Model) {
			t.Helper()
			lines := strings.Split(screen(m), "\n")
			if len(lines) > h {
				t.Errorf("%s at %dx%d is %d lines tall", name, w, h, len(lines))
			}
			for i, l := range lines {
				if lipgloss.Width(l) > w {
					t.Errorf("%s at %dx%d: line %d is %d wide: %q", name, w, h, i+1, lipgloss.Width(l), l)
				}
			}
		}
		m, _ := newModel(t, &fake{})
		_, _ = m.Update(tea.WindowSizeMsg{Width: w, Height: h})
		check("menu", m)
		toLinkScreen(m)
		typeText(m, "https://github.com/octo-org/payments-api/tree/main")
		check("github input", m)

		rm, ck, _, stop := runningModel(t, w, h)
		ck.Set(3 * time.Second)
		check("scanning", rm)
		stop()
		check("cancelled", rm)

		fm, _ := newModel(t, &fake{})
		_, _ = fm.Update(tea.WindowSizeMsg{Width: w, Height: h})
		toLinkScreen(fm)
		typeText(fm, "https://github.com/octo-org/payments-api")
		press(fm, "enter")
		check("scan complete", fm)
		mustContain(t, fm, "Scan complete", "Saved reports", "Report (TXT)", "See full report", "Menu")
	}
}

// exact reports what is wrong with a screen that must be exactly w by h.
func exactProblem(v string, w, h int) string {
	lines := strings.Split(v, "\n")
	if len(lines) != h {
		return fmt.Sprintf("%d lines, want %d", len(lines), h)
	}
	for i, l := range lines {
		if lipgloss.Width(l) != w {
			return fmt.Sprintf("line %d is %d wide, want %d", i+1, lipgloss.Width(l), w)
		}
	}
	return ""
}

func TestScreenIsExactlyTheWindowAndFollowsResizes(t *testing.T) {
	withTrueColour(t)
	sizes := [][2]int{{80, 24}, {200, 60}, {120, 40}, {60, 20}, {45, 13}, {30, 8}, {20, 5}, {101, 33}, {80, 24}}
	m, _ := newModel(t, &fake{})
	for _, sz := range sizes {
		_, _ = m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		if p := exactProblem(m.View(), sz[0], sz[1]); p != "" {
			t.Errorf("menu at %dx%d: %s", sz[0], sz[1], p)
		}
	}
	// the animated scan screen, resized while it runs
	rm, ck, _, stop := runningModel(t, 120, 40)
	defer stop()
	for i, sz := range sizes {
		ck.Set(time.Duration(i) * time.Second)
		_, _ = rm.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		if p := exactProblem(rm.View(), sz[0], sz[1]); p != "" {
			t.Errorf("scanning at %dx%d: %s", sz[0], sz[1], p)
		}
	}
}

func TestWatchSizeReportsEachChangeAndNothingElse(t *testing.T) {
	var mu sync.Mutex
	cur := [2]int{80, 24}
	size := func() (int, int, error) { mu.Lock(); defer mu.Unlock(); return cur[0], cur[1], nil }
	got := make(chan tea.WindowSizeMsg, 16)
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		tui.WatchSize(func(m tea.Msg) { got <- m.(tea.WindowSizeMsg) }, size, time.Millisecond, done)
		close(finished)
	}()
	next := func(w, h int) {
		t.Helper()
		select {
		case m := <-got:
			if m.Width != w || m.Height != h {
				t.Fatalf("got %dx%d, want %dx%d", m.Width, m.Height, w, h)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("no size message for %dx%d", w, h)
		}
	}
	next(80, 24)
	for _, sz := range [][2]int{{100, 30}, {50, 10}} {
		mu.Lock()
		cur = sz
		mu.Unlock()
		next(sz[0], sz[1])
	}
	time.Sleep(20 * time.Millisecond)
	select {
	case m := <-got:
		t.Fatalf("a size message came although nothing changed: %v", m)
	default:
	}
	close(done)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("WatchSize did not stop")
	}
}

func TestCanvasColourIsSetOnlyInWindowsTerminalAndPutBack(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	var b strings.Builder
	restore := tui.PaintCanvas(&b, env(map[string]string{"WT_SESSION": "x"}))
	if b.String() != "\x1b]11;rgb:17/17/17\x1b\\" {
		t.Fatalf("set sequence = %q", b.String())
	}
	b.Reset()
	restore()
	if b.String() != "\x1b]111\x1b\\" {
		t.Fatalf("restore sequence = %q", b.String())
	}
	for name, kv := range map[string]map[string]string{"other terminal": {}, "no colour": {"WT_SESSION": "x", "NO_COLOR": "1"}} {
		b.Reset()
		tui.PaintCanvas(&b, env(kv))()
		if b.Len() != 0 {
			t.Errorf("%s: wrote %q", name, b.String())
		}
	}
}
