package tui_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"encrypinv/internal/tui"
)

// fake is a Backend that writes small report files and can be told to block.
type fake struct {
	block   chan struct{} // when set, Scan waits for it or for cancellation
	resync  error
	scanned []string

	links    []tui.LinkRequest
	linkErr  func(tui.LinkRequest) error // when set, ScanLink returns its error
	linkBase []string
	counts   [2]int // when set, the scan reports this much progress (done, total)
}

func (f *fake) ScanLink(ctx context.Context, req tui.LinkRequest, base string, prog *tui.Progress) (tui.Run, error) {
	f.links = append(f.links, req)
	f.linkBase = append(f.linkBase, base)
	prog.Set("Cloning")
	if f.counts[1] > 0 {
		prog.SetCount(f.counts[0], f.counts[1])
	}
	if f.linkErr != nil {
		if err := f.linkErr(req); err != nil {
			return tui.Run{}, err
		}
	}
	if f.block != nil {
		select {
		case <-ctx.Done():
			return tui.Run{}, context.Canceled
		case <-f.block:
		}
	}
	prog.Set("Scanning")
	_ = os.MkdirAll(filepath.Dir(base), 0o755)
	_ = os.WriteFile(base+".json", []byte("{}"), 0o644)
	_ = os.WriteFile(base+".txt", []byte("REVIEW\nreport of a repository\n"), 0o644)
	return tui.Run{Total: 5, Real: 2, Mentions: 3, FilesRead: 9, JSONPath: base + ".json", TextPath: base + ".txt"}, nil
}

func (f *fake) Scan(ctx context.Context, folder, base string) (tui.Run, error) {
	f.scanned = append(f.scanned, folder)
	if f.block != nil {
		select {
		case <-ctx.Done():
			return tui.Run{}, context.Canceled
		case <-f.block:
		}
	}
	_ = os.MkdirAll(filepath.Dir(base), 0o755)
	_ = os.WriteFile(base+".json", []byte("{}"), 0o644)
	_ = os.WriteFile(base+".txt", []byte("REVIEW\nline one of the report\nline two\n"), 0o644)
	return tui.Run{Total: 12, Real: 4, Mentions: 8, Leads: 2, FilesRead: 30, JSONPath: base + ".json", TextPath: base + ".txt"}, nil
}
func (f *fake) Resync(context.Context) (string, error) { return "data is current", f.resync }
func (f *fake) Info() tui.Info {
	return tui.Info{AppVersion: "9.9", DataVersion: "2026.12.0", DataSource: "built-in"}
}

func newModel(t *testing.T, be tui.Backend) (*tui.Model, *tui.Store) {
	t.Helper()
	st := &tui.Store{Dir: filepath.Join(t.TempDir(), "state")}
	if err := st.SaveSettings(tui.Settings{ReportDir: filepath.Join(t.TempDir(), "reports")}); err != nil {
		t.Fatal(err)
	}
	return tui.New(be, st, time.Now), st
}

func keyMsg(k string) tea.KeyMsg {
	switch k {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "backspace":
		return tea.KeyMsg{Type: tea.KeyBackspace}
	case "ctrl+u":
		return tea.KeyMsg{Type: tea.KeyCtrlU}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
}

// feed runs a command and feeds its messages back, except timer ticks.
func feed(m *tui.Model, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	msg := cmd()
	if b, ok := msg.(tea.BatchMsg); ok {
		for _, c := range b {
			feed(m, c)
		}
		return
	}
	if strings.Contains(strings.ToLower(typeName(msg)), "tick") {
		return
	}
	_, next := m.Update(msg)
	feed(m, next)
}

func typeName(v any) string { return strings.TrimPrefix(strings.TrimPrefix(sprintT(v), "tui."), "*") }

func press(m *tui.Model, keys ...string) {
	for _, k := range keys {
		_, cmd := m.Update(keyMsg(k))
		feed(m, cmd)
	}
}

func screen(m *tui.Model) string { return m.View() }

// walkTo moves the folder picker from the top list to dir, one folder at a
// time, by pressing keys and reading the screen, as a person would.
func walkTo(t *testing.T, m *tui.Model, dir string) {
	t.Helper()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real // the long form of a Windows short name such as SARVAP~1
	}
	dir = filepath.Clean(dir)
	vol := filepath.VolumeName(dir)
	rest := strings.TrimPrefix(dir, vol)
	var parts []string
	if vol != "" {
		parts = append(parts, vol+`\`)
	}
	for _, p := range strings.Split(strings.Trim(rest, `\/`), string(filepath.Separator)) {
		if p != "" {
			parts = append(parts, p)
		}
	}
	for _, name := range parts {
		want := "> " + name
		if vol == "" || name != vol+`\` {
			want += "/"
		}
		for i := 0; !hasLine(m.View(), want) && i < 5000; i++ {
			press(m, "down")
		}
		if !hasLine(m.View(), want) {
			t.Fatalf("folder %q not found while walking to %s:\n%s", name, dir, m.View())
		}
		press(m, "enter")
	}
}

// hasLine reports whether some line of the screen is exactly want, ignoring
// the margin and trailing spaces.
func hasLine(screen, want string) bool {
	for _, l := range strings.Split(screen, "\n") {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}

func mustContain(t *testing.T, m *tui.Model, want ...string) {
	t.Helper()
	v := screen(m)
	for _, w := range want {
		if !strings.Contains(v, w) {
			t.Errorf("screen lacks %q:\n%s", w, v)
		}
	}
}

func TestMenuListsTheFourAreas(t *testing.T) {
	m, _ := newModel(t, &fake{})
	mustContain(t, m, "Scan", "History", "About", "Settings")
}

func TestScanFlowFromFolderToFullReport(t *testing.T) {
	be := &fake{}
	m, st := newModel(t, be)
	target := t.TempDir()

	press(m, "enter") // Scan: first choose what to scan
	mustContain(t, m, "Folder on this computer", "GitHub link")
	press(m, "enter") // Folder: the picker opens at the top, not in the working directory
	mustContain(t, m, "choose folder")
	walkTo(t, m, target)
	mustContain(t, m, "Choose this folder")
	press(m, "s")
	mustContain(t, m, "Run scan", "Cancel")
	press(m, "enter") // Run scan: the fake finishes at once
	mustContain(t, m, "Scan complete", "Found", "12", "Files read", "Time taken", "See full report")
	if len(be.scanned) != 1 {
		t.Fatalf("scanned %v", be.scanned)
	}
	h := st.History()
	if len(h) != 1 || h[0].Total != 12 || h[0].Status != "done" {
		t.Fatalf("history = %+v", h)
	}
	if _, err := os.Stat(h[0].TextPath); err != nil {
		t.Fatalf("report not saved: %v", err)
	}
	press(m, "enter") // See full report
	mustContain(t, m, "line one of the report")
	press(m, "esc")
	mustContain(t, m, "Scan complete")
}

func TestCancelBeforeAndDuringScan(t *testing.T) {
	be := &fake{block: make(chan struct{})}
	m, st := newModel(t, be)
	press(m, "enter", "enter")
	walkTo(t, m, t.TempDir())
	press(m, "s")
	press(m, "right", "enter") // Cancel on the ready screen
	mustContain(t, m, "History", "Settings")
	if len(be.scanned) != 0 {
		t.Fatal("scan started although Cancel was chosen")
	}

	press(m, "enter", "enter")
	walkTo(t, m, t.TempDir())
	press(m, "s")
	_, cmd := m.Update(keyMsg("enter")) // Run scan; the scan now blocks
	done := make(chan struct{})
	go func() { feed(m, cmd); close(done) }()
	time.Sleep(50 * time.Millisecond)
	mustContain(t, m, "Scanning", "Cancel")
	_, _ = m.Update(keyMsg("esc")) // cancel
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not stop the scan")
	}
	mustContain(t, m, "Scan cancelled", "Nothing was saved")
	if h := st.History(); len(h) != 1 || h[0].Status != "cancelled" {
		t.Fatalf("history = %+v", h)
	}
}

func TestHistoryEmptyThenListsRunsAndRemoves(t *testing.T) {
	m, st := newModel(t, &fake{})
	press(m, "down", "enter")
	mustContain(t, m, "No scans yet")
	press(m, "esc")
	_ = st.Add(tui.Run{ID: "a", Folder: "/x/alpha", Started: time.Now().Add(-time.Hour), Status: "done", Total: 3, DurationMS: 1500})
	_ = st.Add(tui.Run{ID: "b", Folder: "/x/beta", Started: time.Now(), Status: "done", Total: 7, DurationMS: 90000})
	press(m, "enter") // the menu cursor stays on History
	v := screen(m)
	if !(strings.Contains(v, "beta") && strings.Contains(v, "alpha") && strings.Index(v, "beta") < strings.Index(v, "alpha")) {
		t.Fatalf("history not newest first:\n%s", v)
	}
	press(m, "enter") // details of beta
	mustContain(t, m, "Found", "7", "1 m 30 s", "Remove from history")
	press(m, "right", "enter") // Remove from history (report files are gone, so no See full report button)
	if h := st.History(); len(h) != 1 || h[0].ID != "a" {
		t.Fatalf("after remove: %+v", h)
	}
}

func TestSettingsReportFolderAndResync(t *testing.T) {
	be := &fake{resync: errors.New("no update host is configured")}
	m, st := newModel(t, be)
	press(m, "down", "down", "down", "enter") // Settings
	mustContain(t, m, "Resync data", "Report folder")
	press(m, "enter") // Resync fails
	mustContain(t, m, "no update host is configured")
	be.resync = nil
	press(m, "enter")
	mustContain(t, m, "data is current")

	if err := os.MkdirAll(st.Settings().ReportDir, 0o755); err != nil {
		t.Fatal(err)
	}
	press(m, "down", "enter") // change report folder: opens at the current report folder
	mustContain(t, m, "report folder")
	press(m, "s")
	if got := st.Settings().ReportDir; got == "" {
		t.Fatal("report folder not saved")
	}
	mustContain(t, m, "Reports will be saved")
}

func TestAboutShowsVersionsAndHelp(t *testing.T) {
	m, _ := newModel(t, &fake{})
	press(m, "down", "down", "enter")
	mustContain(t, m, "9.9", "2026.12.0", "Updates", "How to use")
	press(m, "esc")
	mustContain(t, m, "Settings")
}

func TestStoreKeepsNewestFirstAndDefaultsReportDir(t *testing.T) {
	st := &tui.Store{Dir: t.TempDir()}
	if st.Settings().ReportDir == "" {
		t.Fatal("no default report folder")
	}
	for i, id := range []string{"1", "2", "3"} {
		_ = st.Add(tui.Run{ID: id, Started: time.Unix(int64(1000+i), 0)})
	}
	h := st.History()
	if len(h) != 3 || h[0].ID != "3" || h[2].ID != "1" {
		t.Fatalf("order %+v", h)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, "history.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if len(st.History()) != 0 {
		t.Fatal("damaged history should read as empty")
	}
}

// TestRealEngineScan runs the real scan on a tiny folder and checks the metrics and files.
func TestRealEngineScan(t *testing.T) {
	dir := t.TempDir()
	src := "package main\n\nimport (\n\t\"crypto/sha256\"\n\t\"fmt\"\n)\n\nfunc main() { fmt.Println(sha256.Sum256([]byte(\"x\"))) }\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(t.TempDir(), "out", "r-1")
	t.Setenv("ENCRYP_CACHE_DIR", t.TempDir())
	t.Setenv("ENCRYP_CONFIG_DIR", t.TempDir())
	r, err := tui.CLI{Version: "test"}.Scan(context.Background(), dir, base)
	if err != nil {
		t.Fatal(err)
	}
	if r.Real < 1 || r.Total < r.Real || r.FilesRead < 1 {
		t.Fatalf("metrics %+v", r)
	}
	for _, p := range []string{r.JSONPath, r.TextPath, r.CSVPath, r.MDPath} {
		if st, err := os.Stat(p); err != nil || st.Size() == 0 {
			t.Fatalf("report file %s: %v", p, err)
		}
	}
	// a folder that does not exist is a failure with a reason, and leaves no files
	if _, err := (tui.CLI{}).Scan(context.Background(), filepath.Join(dir, "nope"), filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("scanning a missing folder should fail")
	}
	// a cancelled scan leaves nothing behind
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b2 := filepath.Join(t.TempDir(), "c")
	if _, err := (tui.CLI{}).Scan(ctx, dir, b2); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled scan returned %v", err)
	}
	if _, err := os.Stat(b2 + ".json"); err == nil {
		t.Fatal("cancelled scan left a report")
	}
}

// TestPickerStartsAtTheTopAndClimbsBackToIt checks the browser reaches every level.
func TestPickerStartsAtTheTopAndClimbsBackToIt(t *testing.T) {
	m, _ := newModel(t, &fake{})
	press(m, "enter", "enter")
	top := screen(m)
	if runtime.GOOS != "windows" {
		// the top is the root folder "/", which can itself be chosen
		if !hasLine(top, "choose folder  /") {
			t.Fatalf("the picker does not start at the root folder:\n%s", top)
		}
		walkTo(t, m, t.TempDir())
		for i := 0; i < 40 && !hasLine(screen(m), "choose folder  /"); i++ {
			press(m, "left") // up one level at a time
		}
		if v := screen(m); !hasLine(v, "choose folder  /") {
			t.Fatalf("never got back to the root:\n%s", v)
		}
		return
	}
	// on Windows the top is the list of drives, with no folder to choose
	if strings.Contains(top, "Choose this folder") {
		t.Fatalf("the top list has no folder to choose:\n%s", top)
	}
	press(m, "s") // nothing to choose here: stays on the picker
	mustContain(t, m, "choose folder")
	walkTo(t, m, t.TempDir())
	for i := 0; i < 40 && strings.Contains(screen(m), "Choose this folder"); i++ {
		press(m, "left") // up one level at a time
	}
	if v := screen(m); strings.Contains(v, "Choose this folder") {
		t.Fatalf("never got back to the top:\n%s", v)
	}
}
