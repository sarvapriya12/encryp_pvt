package tui

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"encrypinv/internal/gitscan"
	"encrypinv/internal/tui/cat"
)

var spin = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// Verbs are the labels that take turns in the main button's place while a scan
// runs, in this order, one every VerbEvery. All are 17 columns wide, trailing
// spaces included, so the button never changes size.
var Verbs = [...]string{
	"Ciphering...     ",
	"Fingerprinting...",
	"Unsealing...     ",
	"Handshaking...   ",
	"Nonce-hunting... ",
}

// verbMillis is how long each label stays.
const verbMillis = 1600

// VerbEvery is how long each label stays.
const VerbEvery = verbMillis * time.Millisecond

// VerbAt is the label shown after a scan has run for el.
func VerbAt(el time.Duration) string {
	if el < 0 {
		el = 0
	}
	return Verbs[int(el/VerbEvery)%len(Verbs)]
}

// catFrame is the cat frame to show after a scan has run for el.
func catFrame(frames []string, el time.Duration) string {
	if el < 0 {
		el = 0
	}
	return frames[int(el.Seconds()*cat.FPS)%len(frames)]
}

// View draws the whole screen: the body, then one bar with the keys, filling
// the terminal edge to edge on the approved dark canvas.
func (m *Model) View() string {
	var hint string
	var body []string
	switch m.scr {
	case scMenu:
		body, hint = m.vMenu(), "↑↓ move   enter select   q quit"
	case scSource:
		body, hint = m.vSource(), "↑↓ move   enter select   esc back"
	case scPicker:
		body, hint = m.vPicker(), "↑↓ move   enter open   ← up   s choose this folder   esc cancel"
	case scReady:
		body, hint = m.vReady(), "←→ switch   enter confirm   esc change folder"
	case scLink:
		body, hint = m.vLink(), "enter scan   ctrl+u clear   esc back"
		if m.linkStage == stageToken {
			hint = "enter continue   ctrl+u clear   esc back"
		}
	case scScanning:
		body, hint = m.vScanning(), "enter or esc cancel"
	case scResult:
		body, hint = m.vResult(), "←→ switch   enter confirm   o open file   esc back"
	case scHistory:
		body, hint = m.vHistory(), "↑↓ move   enter details   esc back"
	case scViewer:
		body, hint = m.vViewer(), "↑↓ pgup pgdn scroll   ←→ sideways   o open file   esc back"
	case scAbout:
		body, hint = m.vAbout(), "esc back"
	case scUpdate:
		body, hint = m.vUpdate(), m.updateHint()
	case scSettings:
		body, hint = m.vSettings(), "↑↓ move   enter select   esc back"
	}
	return m.compose(body, hint)
}

// compose puts a body above the key bar and fills the whole terminal with the
// canvas colour: no header, no margin.
func (m *Model) compose(body []string, hint string) string {
	w, h := max(m.w, 1), max(m.h, 1)
	bg, raised := opener(ColorBackground), opener(ColorRaised)
	cut := lipgloss.NewStyle().MaxWidth(w)
	var rows []string
	for _, l := range fit(body, h-1) {
		rows = append(rows, paint(cut.Render(l), bg, w))
	}
	for len(rows) < h-1 {
		rows = append(rows, paint("", bg, w))
	}
	rows = append(rows, paint(cut.Render(sMuted.Render(hint)), raised, w))
	return exact.Replace(strings.Join(rows, "\n"))
}

// fit makes lines at most n tall by dropping blank lines from the bottom up
// and, if that is not enough, lines from the middle: the first line (what this
// is) and the last (the buttons) stay.
func fit(lines []string, n int) []string {
	out := append([]string(nil), lines...)
	for i := len(out) - 2; i > 0 && len(out) > n; i-- {
		if out[i] == "" {
			out = append(out[:i], out[i+1:]...)
		}
	}
	if len(out) > n && n >= 2 {
		out = append(out[:n-1], out[len(out)-1])
	} else if len(out) > n {
		out = out[:max(n, 0)]
	}
	return out
}

func (m *Model) width() int {
	if m.w > 12 {
		return m.w
	}
	return 60
}

// bodyHeight is how many rows the body has.
func (m *Model) bodyHeight() int { return max(5, m.h-1) }

func (m *Model) elapsed() time.Duration { return m.now().Sub(m.started) }

func padRight(s string, w int) string {
	return s + strings.Repeat(" ", max(0, w-lipgloss.Width(s)))
}

// menuRow is one line of a vertical menu: the selected one has the soft blue
// surface behind it and a ">" in front.
func menuRow(sel bool, label string, w int) string {
	if sel {
		return sSel.Render(padRight("  > "+label, w))
	}
	return "    " + sBold.Render(label)
}

// wrap breaks s into lines of at most w columns.
func wrap(s string, w int) []string {
	return strings.Split(lipgloss.NewStyle().Width(max(w, 4)).Render(s), "\n")
}

// columns puts two blocks of lines side by side.
func columns(left, right []string, lw, gap int) []string {
	n := max(len(left), len(right))
	out := make([]string, n)
	for i := range out {
		var l, r string
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		out[i] = padRight(l, lw) + strings.Repeat(" ", gap) + r
	}
	return out
}

// box is a thin blue-bordered input on the raised surface, three lines tall.
func box(inner string, w int) []string {
	w = max(w, 8)
	edge := func(s string) string { return fg(ColorBrand).Render(s) }
	mid := padRight(" "+inner, w-2)
	return []string{
		edge("┌" + strings.Repeat("─", w-2) + "┐"),
		edge("│") + paint(mid, opener(ColorRaised), w-2) + edge("│"),
		edge("└" + strings.Repeat("─", w-2) + "┘"),
	}
}

func cursorBox(text string, w int) []string {
	return box(sBrand.Render(">")+" "+sBold.Render(clip(text, w-8))+sBrand.Render("█"), w)
}

func row(label, value string) string {
	return sMuted.Render(padRight(label, 20)) + value
}

func (m *Model) vMenu() []string {
	var out []string
	if m.width() >= len(logo[0]) {
		for _, l := range logo {
			out = append(out, sText.Render(l))
		}
	} else {
		out = append(out, sBold.Render("ENCRYPP"))
	}
	out = append(out, "", sMuted.Render("Find where cryptography is used in your code."), "")
	for i, it := range menuItems {
		out = append(out, menuRow(i == m.cur, it, m.width()))
	}
	return out
}

func (m *Model) vSource() []string {
	out := []string{sMuted.Render("What do you want to scan?"), ""}
	for i, it := range sourceItems {
		out = append(out, menuRow(i == m.src, it, m.width()))
	}
	return append(out, "", sMuted.Render("A GitHub link is copied into a temporary folder, scanned, and then deleted."))
}

func (m *Model) pickTitle() string {
	if m.pickFor == "reports" {
		return "report folder"
	}
	return "choose folder"
}

func (m *Model) vPicker() []string {
	p := m.pk
	where := p.dir
	if where == "" {
		where = "This PC"
	}
	out := []string{sBold.Render(m.pickTitle()) + sMuted.Render("  "+clip(where, m.width()-20)), ""}
	its := p.items()
	room := m.bodyHeight() - 2
	if p.problem != "" {
		room -= 2
	}
	room = max(room, 1)
	if p.cur < p.top {
		p.top = p.cur
	}
	if p.cur >= p.top+room {
		p.top = p.cur - room + 1
	}
	end := min(p.top+room, len(its))
	for i := p.top; i < end; i++ {
		label := clip(its[i].label, m.width()-4)
		if i == p.cur {
			out = append(out, sSel.Render(padRight("> "+label, m.width())))
		} else {
			out = append(out, "  "+sText.Render(label))
		}
	}
	if len(its) == 0 {
		out = append(out, sMuted.Render("nothing here"))
	}
	if p.problem != "" {
		out = append(out, "", sProb.Render(p.problem))
	}
	return out
}

func (m *Model) vReady() []string {
	out := []string{sMuted.Render("Folder")}
	out = append(out, box(sBrand.Render(">")+" "+sBold.Render(clip(m.folder, m.width()-8)), m.width())...)
	out = append(out, "", sMuted.Render("Reports directory"), sText.Render(clip(m.set.ReportDir, m.width())), "")
	return append(out, primary("Run scan", true)+"    "+plain("Cancel", m.btn == 1))
}

func (m *Model) vLink() []string {
	bw := m.width()
	if m.linkStage == stageToken {
		out := wrap(sProb.Render(m.linkErr), bw)
		out = append(out, "", sMuted.Render("Access token (hidden)"))
		out = append(out, box(sBrand.Render(">")+" "+sBold.Render(strings.Repeat("•", min(len(m.token), max(bw-10, 1))))+sBrand.Render("█"), bw)...)
		out = append(out, "")
		out = append(out, wrap(sMuted.Render("It needs read access to the repository: a fine-grained token with Contents: read, or a classic token with the repo scope. It is used for this scan only and is never saved, written to a report or shown."), bw)...)
		return append(out, "", primary("Continue", len(m.token) > 0)+"    "+plain("< Back", false))
	}
	text := string(m.link)
	repo, err := gitscan.ParseURL(text)
	valid := strings.TrimSpace(text) != "" && err == nil

	out := []string{sMuted.Render("Repository URL")}
	out = append(out, cursorBox(text, bw)...)
	out = append(out, "", linkHint(text, m.linkErr), "")

	name, branch := sMuted.Render("-"), sMuted.Render("-")
	if valid {
		name, branch = sBold.Render(repo.Display()), sBold.Render(orDefault(repo.Branch))
	}
	lw := (bw - 4) / 2
	left := []string{
		sMuted.Render("[root]") + " " + name,
		sMuted.Render("├──") + " " + sBold.Render("branch:") + " " + branch,
		sMuted.Render("└──") + " " + sBold.Render("source: github"),
	}
	right := []string{sMuted.Render("Reports directory")}
	for _, l := range wrap(clip(m.set.ReportDir, bw), bw-lw-4) {
		right = append(right, sBold.Render(strings.TrimRight(l, " ")))
	}
	right = append(right, "")
	for _, l := range wrap("Private repository? Uses saved Git or GitHub CLI credentials, then prompts for a token if needed.", bw-lw-4) {
		right = append(right, sMuted.Render(strings.TrimRight(l, " ")))
	}
	out = append(out, columns(left, right, lw, 4)...)
	return append(out, "", primary("Scan repository", valid)+"    "+plain("< Back", false))
}

func orDefault(branch string) string {
	if branch == "" {
		return "default"
	}
	return branch
}

// linkHint is the live line under the text box: green only when the link is
// recognised.
func linkHint(text, problem string) string {
	if problem != "" {
		return sProb.Render("[!] " + problem)
	}
	if strings.TrimSpace(text) == "" {
		return sMuted.Render("[!] Enter a GitHub repository URL")
	}
	if _, err := gitscan.ParseURL(text); err != nil {
		return sMuted.Render("[!] " + linkProblem(err))
	}
	return sOK.Render("[ok] Repository URL recognized")
}

// scanTarget is what a running scan is about: its short name and the full
// folder or link.
func (m *Model) scanTarget() (name, where string) {
	if m.kind == KindGitHub {
		return filepath.Base(strings.TrimSuffix(m.folder, "/")), strings.TrimSpace(string(m.link))
	}
	name = filepath.Base(m.folder)
	if name == "." || name == string(filepath.Separator) || name == "" {
		name = m.folder
	}
	return name, m.folder
}

// liveWidth is the width of the column of live numbers beside the cat.
const liveWidth = 34

func (m *Model) vScanning() []string {
	bw := m.width()
	el := m.elapsed()
	name, where := m.scanTarget()
	out := []string{sBrand.Render("[~]") + " " + sBold.Render("Scanning "+name), sMuted.Render(clip(where, bw)), ""}

	phase := "Reading and analysing files..."
	if m.kind == KindGitHub {
		stage := m.prog.Get()
		if stage == "" {
			stage = "Checking link"
		}
		phase = stage + "..."
	}
	// The scanner does not report counts while it works, so only the clock is
	// live; the rest is filled in when the scan ends.
	live := []string{
		padRight(sMuted.Render("Elapsed"), liveWidth-lipgloss.Width(dur(el))) + sBold.Render(dur(el)), rule(liveWidth),
		padRight(sMuted.Render("Files read"), liveWidth-1) + sMuted.Render("-"), rule(liveWidth),
		padRight(sMuted.Render("Found"), liveWidth-1) + sMuted.Render("-"), rule(liveWidth),
		"", sMuted.Render(phase),
	}
	const fixedRows = 9 // every other row of this screen, key bar included
	rows := m.h - fixedRows
	leftW := bw - liveWidth - 4
	if cols := cat.FitColumns(leftW, rows); cols >= narrowestCat {
		frame := strings.Split(catFrame(cat.Frames(cols), el), "\n")
		left := make([]string, len(frame))
		pad := strings.Repeat(" ", (leftW-cols)/2)
		for i, l := range frame {
			left[i] = pad + fg(ColorCat).Render(l)
		}
		top := max(0, (len(left)-len(live))/2)
		right := append(make([]string, top), live...)
		out = append(out, columns(left, right, leftW, 4)...)
	} else {
		out = append(out, live...)
	}
	label, frac := "preparing...", 0.0
	if f, known := m.prog.Fraction(); known {
		frac, label = f, fmt.Sprintf("%d%%", int(f*100))
		if f >= 1 {
			label = "finishing..."
		}
	}
	out = append(out, "", padRight(sText.Render("Scan progress"), bw-len(label))+sMuted.Render(label), progressBar(bw, frac), "")
	return append(out, sPrim.Render(" "+VerbAt(el)+" ")+"    "+sBold.Render("Cancel"))
}

// narrowestCat is the narrowest cat that still reads as a cat.
const narrowestCat = 24

func (m *Model) resultTitle() string {
	switch m.run.Status {
	case "done":
		return "scan complete"
	case "cancelled":
		return "scan cancelled"
	}
	return "scan failed"
}

func (m *Model) resultStatus() string {
	switch m.run.Status {
	case "done":
		return "[ done ]"
	case "cancelled":
		return "[ cancelled ]"
	}
	return "[ failed ]"
}

// cells lays out label/value pairs in as many rows as the width needs.
func cells(items [][2]string, w int) []string {
	const cellWidth = 19
	per := max(1, w/cellWidth)
	var out []string
	for i := 0; i < len(items); i += per {
		var labels, values string
		for _, it := range items[i:min(i+per, len(items))] {
			labels += padRight(sMuted.Render(it[0]), cellWidth)
			values += padRight(it[1], cellWidth)
		}
		if i > 0 {
			out = append(out, "")
		}
		out = append(out, labels, values)
	}
	return out
}

func (m *Model) vResult() []string {
	bw := m.width()
	r := m.run
	what := "Folder"
	if r.Kind == KindGitHub {
		what = "Repository"
	}
	var out []string
	switch r.Status {
	case "done":
		out = append(out, sBrand.Render("[ok] Scan complete"), "")
	case "cancelled":
		out = append(out, sMuted.Render("[!] Scan cancelled"), "")
	default:
		out = append(out, sProb.Render("[!] Scan failed"), "")
	}
	out = append(out,
		row(what, sBold.Render(clip(r.Folder, bw-20))),
		row("Date", sBold.Render(r.Started.Local().Format("2006-01-02 15:04"))),
		row("Time taken", sBold.Render(dur(time.Duration(r.DurationMS)*time.Millisecond))))
	switch r.Status {
	case "done":
		out = append(out, rule(bw))
		out = append(out, cells([][2]string{
			{"Found", sBrand.Render(num(r.Total))},
			{"Code that uses it", sBold.Render(num(r.Real))},
			{"Names in code", sBold.Render(num(r.Mentions))},
			{"Leads", sBold.Render(num(r.Leads))},
			{"Files read", sBold.Render(num(r.FilesRead))},
		}, bw)...)
		out = append(out, rule(bw), sMuted.Render("Saved reports"), sBold.Render(clip(dirOf(r)+string(filepath.Separator), bw)))
		for _, f := range []struct{ label, path string }{
			{"Report (TXT)", r.TextPath}, {"Full data (JSON)", r.JSONPath}, {"Spreadsheet (CSV)", r.CSVPath}, {"Summary (MD)", r.MDPath},
		} {
			out = append(out, row(f.label, sText.Render(clip(filepath.Base(f.path), bw-20))))
		}
	case "failed":
		out = append(out, "")
		for _, l := range wrap(r.Error, bw) {
			out = append(out, sProb.Render(strings.TrimRight(l, " ")))
		}
	default:
		out = append(out, "", sMuted.Render("Nothing was saved."))
	}
	if r.Status == "done" && r.Error != "" {
		out = append(out, "", sProb.Render(clip(r.Error, bw)))
	}
	out = append(out, "")
	var btns []string
	for i, label := range m.resultButtons() {
		if label == "See full report" {
			btns = append(btns, primary(label, true))
		} else {
			btns = append(btns, plain(label, m.btn == i))
		}
	}
	return append(out, strings.Join(btns, "    "))
}

// dirOf is the folder the reports of a run were written to.
func dirOf(r *Run) string {
	for _, p := range []string{r.TextPath, r.JSONPath, r.CSVPath, r.MDPath} {
		if p != "" {
			return filepath.Dir(p)
		}
	}
	return ""
}

func (m *Model) vHistory() []string {
	if len(m.hist) == 0 {
		return []string{sMuted.Render("No scans yet. Run one from the menu.")}
	}
	room := max(m.bodyHeight()-1, 1)
	if m.cur < m.top {
		m.top = m.cur
	}
	if m.cur >= m.top+room {
		m.top = m.cur - room + 1
	}
	end := min(m.top+room, len(m.hist))
	out := []string{sMuted.Render(fmt.Sprintf("  %-17s %-24s %9s  %s", "Date", "Folder", "Found", "Time"))}
	for i := m.top; i < end; i++ {
		r := m.hist[i]
		found := num(r.Total)
		if r.Status != "done" {
			found = r.Status
		}
		line := fmt.Sprintf("%-17s %-24s %9s  %s", r.Started.Local().Format("2006-01-02 15:04"),
			clip(historyName(r), 24), found, dur(time.Duration(r.DurationMS)*time.Millisecond))
		if i == m.cur {
			out = append(out, sSel.Render(padRight("> "+line, m.width())))
		} else {
			out = append(out, "  "+sText.Render(line))
		}
	}
	return out
}

func historyName(r Run) string {
	if r.Kind == KindGitHub {
		return r.Folder
	}
	return filepath.Base(r.Folder)
}

func (m *Model) vViewer() []string {
	room := m.bodyHeight() - 1
	end := min(m.vY+room, len(m.vLines))
	w := m.width()
	var out []string
	for _, l := range m.vLines[m.vY:end] {
		r := []rune(l)
		if m.vX < len(r) {
			r = r[m.vX:]
		} else {
			r = nil
		}
		if len(r) > w {
			r = r[:w]
		}
		out = append(out, sText.Render(string(r)))
	}
	return append(out, sMuted.Render(fmt.Sprintf("line %d of %d", m.vY+1, len(m.vLines))))
}

func (m *Model) vAbout() []string {
	in := m.info
	out := []string{
		row("Encrypp", sBold.Render(in.AppVersion)),
		row("Knowledge data", sBold.Render(orDash(in.DataVersion)+" ("+orDash(in.DataSource)+")")),
	}
	if in.Expires != "" {
		out = append(out, row("Data valid until", sBold.Render(in.Expires)))
	}
	out = append(out, "", sBold.Render("Updates"),
		sMuted.Render("  Data: ")+sText.Render(updateLine(in)),
		sMuted.Render("  App:  ")+sText.Render("install a newer build to update the app itself"),
		"", sBold.Render("How to use"),
		sMuted.Render("  1. ")+sText.Render("Scan → pick the folder of a project, or paste a GitHub link → Run scan"),
		sMuted.Render("  2. ")+sText.Render("When it finishes, see the numbers and open the full report"),
		sMuted.Render("  3. ")+sText.Render("History keeps every run; Settings changes where reports go"),
		"")
	for _, l := range wrap("Encrypp reads code and never runs it. Names written in code are marked as low-confidence; a call to a crypto library is a firm finding.", m.width()) {
		out = append(out, sMuted.Render(strings.TrimRight(l, " ")))
	}
	return out
}

func updateLine(in Info) string {
	switch {
	case in.Available != "":
		return "version " + in.Available + " is waiting (Settings → Resync data)"
	case strings.HasPrefix(in.UpdateCheck, "disabled: no signing keys"):
		return "no update host is configured in this build"
	case in.UpdateCheck != "":
		return in.UpdateCheck
	}
	return "unknown"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (m *Model) vSettings() []string {
	sync := "Resync data"
	if m.resyncing {
		sync = spin[(m.frame/2)%len(spin)] + " Resyncing…"
	}
	var out []string
	notify := "On"
	if m.set.NotifyOff {
		notify = "Off"
	}
	for i, label := range []string{sync, "Report folder   " + clip(m.set.ReportDir, m.width()-24), "Notify when a scan finishes   " + notify} {
		if i == m.cur {
			out = append(out, sSel.Render(padRight("> "+label, m.width())))
		} else {
			out = append(out, "  "+sBold.Render(label))
		}
	}
	out = append(out, "", row("Knowledge data", sBold.Render(orDash(m.info.DataVersion)+" ("+orDash(m.info.DataSource)+")")))
	host := m.info.Host
	if host == "" || strings.HasSuffix(host, ".invalid") {
		host = "not set up in this build"
	}
	out = append(out, row("Update host", sBold.Render(host)))
	if m.resyncMsg != "" {
		st := sMuted
		if m.resyncBad {
			st = sProb
		}
		out = append(out, "", st.Render(m.resyncMsg))
	}
	if m.note != "" {
		out = append(out, "", sMuted.Render(m.note))
	}
	return out
}
