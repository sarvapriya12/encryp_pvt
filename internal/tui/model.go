package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"

	"encrypinv/internal/gitscan"
	"encrypinv/internal/tui/cat"
)

type screen int

const (
	scMenu screen = iota
	scPicker
	scReady
	scScanning
	scResult
	scHistory
	scViewer
	scAbout
	scSettings
	scSource
	scLink
	scUpdate
)

var menuItems = []string{"Scan", "History", "About", "Settings", "Quit"}

// sourceItems are the two things the Scan screen can scan.
var sourceItems = []string{"Folder on this computer", "GitHub link"}

type (
	scanDoneMsg struct {
		run Run
		err error
	}
	resyncDoneMsg struct {
		text string
		err  error
	}
	tickMsg time.Time
)

// viewBytes bounds how much of a report the viewer loads.
const viewBytes = 16 << 20

// Model is the whole application state. It is a Bubble Tea model.
type Model struct {
	be  Backend
	st  *Store
	set Settings
	now func() time.Time

	w, h int
	scr  screen
	cur  int // menu, history and settings cursor

	pk      *picker
	pickFor string // "scan" or "reports"
	folder  string // what is being scanned: a folder path, or owner/repo for a link
	kind    string // "" for a folder, KindGitHub for a link
	btn     int

	src       int    // cursor of the choice between a folder and a link
	link      []rune // the link typed or pasted
	token     []rune // a pasted access token, shown masked, never saved
	linkStage int
	linkErr   string
	prog      *Progress

	run     *Run
	runFrom screen // where the result screen was opened from

	cancel  context.CancelFunc
	started time.Time
	frame   int

	hist []Run
	top  int

	vLines []string
	vY, vX int
	vBack  screen
	vTitle string

	info      Info
	resyncing bool
	resyncMsg string
	resyncBad bool
	note      string

	upd updateState

	focused  bool     // the app's window is the one in front (assumed until told otherwise)
	notifier Notifier // nil: no desktop notifications
}

// New builds the model. now is the clock (tests pass a fixed one).
func New(be Backend, st *Store, now func() time.Time) *Model {
	if now == nil {
		now = time.Now
	}
	if st.Dir != "" {
		go gitscan.CleanLeftovers(filepath.Join(st.Dir, "clones"), time.Now())
	}
	return &Model{be: be, st: st, set: st.Settings(), now: now, w: 80, h: 24, focused: true}
}

func (m *Model) Init() tea.Cmd { return m.checkUpdate() }

// frameEvery is how often the screen redraws while something runs: the cat's
// frame rate, 11.7 a second (85.47 ms).
var frameEvery = frameInterval()

func frameInterval() time.Duration {
	fps := cat.FPS
	return time.Duration(float64(time.Second) / fps)
}

func tick() tea.Cmd {
	return tea.Tick(frameEvery, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	mod, cmd := m.update(msg)
	m.showUpdate()
	return mod, cmd
}

func (m *Model) update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.FocusMsg:
		m.focused = true
	case tea.BlurMsg:
		m.focused = false
	case updateFoundMsg:
		if v.info != nil && m.upd.info == nil {
			m.upd.info = v.info
		}
	case updateDoneMsg:
		return m, m.updateDone(v.err)
	case tea.WindowSizeMsg:
		m.w, m.h = v.Width, v.Height
	case tickMsg:
		if m.scr == scScanning || m.resyncing || (m.scr == scUpdate && m.upd.state == updRunning) {
			m.frame++
			return m, tick()
		}
	case scanDoneMsg:
		return m, m.finishScan(v)
	case resyncDoneMsg:
		m.resyncing = false
		m.resyncMsg, m.resyncBad = v.text, v.err != nil
		if v.err != nil {
			m.resyncMsg = v.err.Error()
		}
		m.info = m.be.Info()
	case tea.KeyMsg:
		if m.scr == scLink {
			return m, m.keyLink(v)
		}
		return m, m.key(v.String())
	}
	return m, nil
}

func (m *Model) key(k string) tea.Cmd {
	if k == "ctrl+c" {
		switch {
		case m.scr == scScanning && m.cancel != nil:
			m.cancel()
			return nil
		case m.scr == scUpdate && m.upd.state == updRunning && m.cancel != nil:
			m.cancel()
			return nil
		case m.resyncing && m.cancel != nil:
			m.cancel()
			return nil
		}
		return tea.Quit
	}
	switch m.scr {
	case scUpdate:
		return m.keyUpdate(k)
	case scMenu:
		return m.keyMenu(k)
	case scPicker:
		return m.keyPicker(k)
	case scReady:
		return m.keyReady(k)
	case scScanning:
		if k == "esc" || k == "enter" {
			m.cancel()
		}
	case scResult:
		return m.keyResult(k)
	case scHistory:
		m.keyHistory(k)
	case scViewer:
		m.keyViewer(k)
	case scAbout:
		if k == "esc" || k == "q" || k == "enter" {
			m.scr = scMenu
		}
	case scSettings:
		return m.keySettings(k)
	case scSource:
		return m.keySource(k)
	}
	return nil
}

// moveCursor applies up/down keys to a list of n lines.
func moveCursor(k string, cur, n int) int {
	switch k {
	case "up", "k":
		cur--
	case "down", "j":
		cur++
	case "home":
		cur = 0
	case "end":
		cur = n - 1
	}
	if cur < 0 {
		cur = 0
	}
	if cur > n-1 {
		cur = n - 1
	}
	if cur < 0 {
		cur = 0
	}
	return cur
}

func (m *Model) keyMenu(k string) tea.Cmd {
	m.cur = moveCursor(k, m.cur, len(menuItems))
	switch k {
	case "q", "esc":
		return tea.Quit
	case "enter":
		switch menuItems[m.cur] {
		case "Scan":
			m.src, m.scr = 0, scSource
		case "History":
			m.hist, m.cur, m.top, m.scr = m.st.History(), 0, 0, scHistory
		case "About":
			m.info, m.scr = m.be.Info(), scAbout
		case "Settings":
			m.info, m.cur, m.note, m.scr = m.be.Info(), 0, "", scSettings
		case "Quit":
			return tea.Quit
		}
	}
	return nil
}

func (m *Model) keyPicker(k string) tea.Cmd {
	p := m.pk
	switch k {
	case "esc", "q":
		m.src, m.scr = 0, scSource
		if m.pickFor == "reports" {
			m.cur, m.scr = 1, scSettings
		}
	case "up", "k", "down", "j", "home", "end":
		p.cur = moveCursor(k, p.cur, p.count())
	case "backspace", "left", "h":
		p.up()
	case "right", "l":
		if p.opens() {
			p.enter()
		}
	case "s":
		if dir, ok := p.chooseHere(); ok {
			return m.picked(dir)
		}
	case "enter":
		if dir, ok := p.enter(); ok {
			return m.picked(dir)
		}
	}
	return nil
}

func (m *Model) picked(dir string) tea.Cmd {
	if m.pickFor == "reports" {
		m.set.ReportDir = dir
		m.note = "Reports will be saved to this folder."
		if err := m.st.SaveSettings(m.set); err != nil {
			m.note = "Could not save the setting: " + err.Error()
		}
		m.cur, m.scr = 1, scSettings
		return nil
	}
	m.folder, m.kind, m.btn, m.scr = dir, "", 0, scReady
	return nil
}

func (m *Model) keySource(k string) tea.Cmd {
	m.src = moveCursor(k, m.src, len(sourceItems))
	switch k {
	case "esc", "q":
		m.cur, m.scr = 0, scMenu
	case "enter", "right", "l":
		if m.src == 0 {
			m.pk, m.pickFor, m.scr = newPicker(""), "scan", scPicker
			return nil
		}
		m.link, m.token, m.linkErr, m.linkStage, m.scr = nil, nil, "", stageLink, scLink
	}
	return nil
}

func (m *Model) keyReady(k string) tea.Cmd {
	switch k {
	case "left", "right", "tab", "h", "l":
		m.btn = 1 - m.btn
	case "esc":
		m.pk, m.pickFor, m.scr = newPicker(m.folder), "scan", scPicker
	case "q":
		m.scr = scMenu
	case "enter":
		if m.btn == 1 {
			m.scr, m.cur = scMenu, 0
			return nil
		}
		return m.startScan()
	}
	return nil
}

// reportBase is the path, without extension, of the reports for a scan started now.
func (m *Model) reportBase() string {
	name := filepath.Base(m.folder)
	if name == "." || name == string(filepath.Separator) || strings.HasSuffix(name, `:\`) || strings.HasSuffix(name, ":") {
		name = "scan"
	}
	var b strings.Builder
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return filepath.Join(m.set.ReportDir, b.String()+"-"+m.started.Format("20060102-150405"))
}

func (m *Model) startScan() tea.Cmd {
	folder := m.folder
	return m.launch(func(ctx context.Context, be Backend, base string) (Run, error) {
		return be.Scan(ctx, folder, base)
	})
}

// launch runs one scan in the background and starts the clock.
func (m *Model) launch(fn func(ctx context.Context, be Backend, base string) (Run, error)) tea.Cmd {
	ctx, cancel := context.WithCancel(context.Background())
	if m.kind != KindGitHub || m.prog == nil {
		m.prog = &Progress{}
	}
	ctx = WithProgress(ctx, m.prog)
	m.cancel, m.started, m.frame, m.scr = cancel, m.now(), 0, scScanning
	folder, kind, base, be, started := m.folder, m.kind, m.reportBase(), m.be, m.started
	run := func() tea.Msg {
		r, err := fn(ctx, be, base)
		r.Folder, r.Kind, r.Started = folder, kind, started
		return scanDoneMsg{run: r, err: err}
	}
	return tea.Batch(run, tick())
}

func (m *Model) finishScan(v scanDoneMsg) tea.Cmd {
	if m.needsToken(v.err) {
		return nil
	}
	r := v.run
	r.ID, r.Folder, r.Kind, r.Started = m.started.Format("20060102-150405.000"), m.folder, m.kind, m.started
	r.DurationMS = m.now().Sub(m.started).Milliseconds()
	switch {
	case v.err == nil:
		r.Status = "done"
	case v.err == context.Canceled:
		r.Status = "cancelled"
	default:
		r.Status, r.Error = "failed", v.err.Error()
	}
	if err := m.st.Add(r); err != nil && r.Error == "" {
		r.Error = "The scan finished but could not be added to the history: " + err.Error()
	}
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.run, m.runFrom, m.btn, m.scr = &r, scMenu, 0, scResult
	return m.scanNotice(r)
}

// resultButtons are the buttons of the result screen for the run being shown.
func (m *Model) resultButtons() []string {
	var b []string
	if m.run.Status == "done" {
		b = append(b, "See full report")
	}
	if m.runFrom == scHistory {
		return append(b, "Remove from history", "Back")
	}
	return append(b, "Menu")
}

func (m *Model) keyResult(k string) tea.Cmd {
	b := m.resultButtons()
	switch k {
	case "left", "h", "shift+tab":
		m.btn = (m.btn + len(b) - 1) % len(b)
	case "right", "l", "tab":
		m.btn = (m.btn + 1) % len(b)
	case "esc", "q":
		m.leaveResult()
	case "o":
		if m.run.Status == "done" {
			if err := openExternal(m.run.TextPath); err != nil {
				m.run.Error = "Could not open the file: " + err.Error()
			}
		}
	case "enter":
		switch b[m.btn] {
		case "See full report":
			m.showReport(scResult)
		case "Remove from history":
			_ = m.st.Remove(m.run.ID)
			m.hist = m.st.History()
			m.leaveResult()
		default:
			m.leaveResult()
		}
	}
	return nil
}

func (m *Model) leaveResult() {
	if m.runFrom == scHistory {
		m.scr = scHistory
		if m.cur >= len(m.hist) {
			m.cur = len(m.hist) - 1
		}
		if m.cur < 0 {
			m.cur = 0
		}
		return
	}
	m.scr, m.cur = scMenu, 0
}

func (m *Model) showReport(back screen) {
	f, err := os.Open(m.run.TextPath)
	if err != nil {
		m.run.Error = "The report file is no longer there: " + m.run.TextPath
		return
	}
	defer f.Close()
	buf := make([]byte, viewBytes)
	n, _ := f.Read(buf)
	text := strings.ReplaceAll(string(buf[:n]), "\t", "    ")
	if st, e := f.Stat(); e == nil && st.Size() > int64(n) {
		text += "\n… the report is longer than this view shows; open the file to read all of it:\n" + m.run.TextPath + "\n"
	}
	m.vLines, m.vY, m.vX, m.vBack = strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n"), 0, 0, back
	m.vTitle = filepath.Base(m.run.TextPath)
	m.scr = scViewer
}

func (m *Model) keyViewer(k string) {
	page, max := m.bodyHeight()-1, len(m.vLines)-1
	switch k {
	case "esc", "q":
		m.scr = m.vBack
	case "up", "k":
		m.vY--
	case "down", "j":
		m.vY++
	case "pgup", "b":
		m.vY -= page
	case "pgdown", "f", " ":
		m.vY += page
	case "home", "g":
		m.vY, m.vX = 0, 0
	case "end", "G":
		m.vY = max
	case "left", "h":
		m.vX -= 8
	case "right", "l":
		m.vX += 8
	case "o":
		_ = openExternal(m.run.TextPath)
	}
	if m.vY > max {
		m.vY = max
	}
	if m.vY < 0 {
		m.vY = 0
	}
	if m.vX < 0 {
		m.vX = 0
	}
}

func (m *Model) keyHistory(k string) {
	switch k {
	case "esc", "q":
		m.scr, m.cur = scMenu, 1
	case "up", "k", "down", "j", "home", "end":
		m.cur = moveCursor(k, m.cur, len(m.hist))
	case "enter":
		if len(m.hist) > 0 {
			r := m.hist[m.cur]
			m.run, m.runFrom, m.btn, m.scr = &r, scHistory, 0, scResult
		}
	}
}

func (m *Model) keySettings(k string) tea.Cmd {
	const rows = 3
	if m.resyncing {
		return nil
	}
	m.cur = moveCursor(k, m.cur, rows)
	switch k {
	case "esc", "q":
		m.scr, m.cur = scMenu, 3
	case "enter":
		switch m.cur {
		case 0:
			ctx, cancel := context.WithCancel(context.Background())
			m.cancel, m.resyncing, m.resyncMsg, m.frame = cancel, true, "", 0
			be := m.be
			return tea.Batch(func() tea.Msg {
				t, err := be.Resync(ctx)
				return resyncDoneMsg{text: t, err: err}
			}, tick())
		case 1:
			m.pk, m.pickFor, m.note, m.scr = newPicker(m.set.ReportDir), "reports", "", scPicker
		case 2:
			m.set.NotifyOff = !m.set.NotifyOff
			m.note = ""
			if err := m.st.SaveSettings(m.set); err != nil {
				m.note = "The setting could not be saved: " + err.Error()
			}
		}
	}
	return nil
}
