package tui

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"encrypinv/internal/gitscan"
)

var spin = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func (m *Model) View() string {
	var title, body, hint string
	switch m.scr {
	case scMenu:
		title, body, hint = "", m.vMenu(), "↑↓ move   enter select   q quit"
	case scPicker:
		title, body, hint = m.pickTitle(), m.vPicker(), "↑↓ move   enter open   ← up   s choose this folder   esc cancel"
	case scReady:
		title, body, hint = "Scan", m.vReady(), "←→ switch   enter confirm   esc change folder"
	case scScanning:
		title, body, hint = "Scan", m.vScanning(), "enter or esc cancel"
	case scResult:
		title, body, hint = m.resultTitle(), m.vResult(), "←→ switch   enter confirm   o open file   esc back"
	case scHistory:
		title, body, hint = "History", m.vHistory(), "↑↓ move   enter details   esc back"
	case scViewer:
		title, body, hint = m.vTitle, m.vViewer(), "↑↓ pgup pgdn scroll   ←→ sideways   o open file   esc back"
	case scAbout:
		title, body, hint = "About", m.vAbout(), "esc back"
	case scSettings:
		title, body, hint = "Settings", m.vSettings(), "↑↓ move   enter select   esc back"
	case scSource:
		title, body, hint = "Scan", m.vSource(), "↑↓ move   enter select   esc back"
	case scLink:
		title, body, hint = "Scan a GitHub link", m.vLink(), "enter scan   ctrl+u clear   esc back"
		if m.linkStage == stageToken {
			hint = "enter continue   ctrl+u clear   esc back"
		}
	}
	head := sTitle.Render("Encrypp")
	if title != "" {
		head += sDim.Render("  /  ") + sBold.Render(title)
	}
	out := head + "\n\n" + body + "\n\n" + sDim.Render(hint)
	return "\n" + indent(out, "  ") + "\n"
}

func indent(s, pad string) string {
	l := strings.Split(s, "\n")
	for i := range l {
		if l[i] != "" {
			l[i] = pad + l[i]
		}
	}
	return strings.Join(l, "\n")
}

func (m *Model) width() int {
	if m.w > 12 {
		return m.w - 6
	}
	return 60
}

func pointer(sel bool, text string) string {
	if sel {
		return sSel.Render("▸ " + text)
	}
	return "  " + text
}

func (m *Model) vMenu() string {
	var b strings.Builder
	b.WriteString(sDim.Render("Find where cryptography is used in your code.") + "\n\n")
	for i, it := range menuItems {
		b.WriteString(pointer(i == m.cur, it) + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *Model) pickTitle() string {
	if m.pickFor == "reports" {
		return "Choose the report folder"
	}
	return "Choose a folder to scan"
}

func (m *Model) vPicker() string {
	p := m.pk
	where := p.dir
	if where == "" {
		where = "This PC"
	}
	lines := []string{sDim.Render(clip(where, m.width())), ""}
	its := p.items()
	room := m.bodyHeight() - 3
	if p.cur < p.top {
		p.top = p.cur
	}
	if p.cur >= p.top+room {
		p.top = p.cur - room + 1
	}
	end := p.top + room
	if end > len(its) {
		end = len(its)
	}
	for i := p.top; i < end; i++ {
		lines = append(lines, pointer(i == p.cur, clip(its[i].label, m.width()-2)))
	}
	if len(its) == 0 {
		lines = append(lines, sDim.Render("nothing here"))
	}
	if p.problem != "" {
		lines = append(lines, "", sWarn.Render(p.problem))
	}
	return strings.Join(lines, "\n")
}

func (m *Model) vReady() string {
	return sDim.Render("Folder") + "\n" + clip(m.folder, m.width()) + "\n\n" +
		sDim.Render("Reports are saved to ") + clip(m.set.ReportDir, m.width()-24) + "\n\n" +
		buttons([]string{"Run scan", "Cancel"}, m.btn)
}

func (m *Model) vSource() string {
	var b strings.Builder
	b.WriteString(sDim.Render("What do you want to scan?") + "\n\n")
	for i, it := range sourceItems {
		b.WriteString(pointer(i == m.src, it) + "\n")
	}
	b.WriteString("\n" + sDim.Render("A GitHub link is copied into a temporary folder, scanned, and then deleted."))
	return b.String()
}

// box draws a one-line text box with a cursor.
func box(text string, w int) string {
	return sBold.Render("> ") + clip(text, w-4) + sSel.Render("█")
}

func (m *Model) vLink() string {
	var b strings.Builder
	if m.linkStage == stageToken {
		b.WriteString(sWarn.Render(m.linkErr) + "\n\n")
		b.WriteString(sDim.Render("Access token (hidden)") + "\n")
		b.WriteString(box(strings.Repeat("•", len(m.token)), m.width()) + "\n\n")
		b.WriteString(sDim.Render("It needs read access to the repository: a fine-grained token with Contents: read,\nor a classic token with the repo scope. It is used for this scan only and is never\nsaved, written to a report or shown.") + "\n")
		return b.String()
	}
	b.WriteString(sDim.Render("Paste the link of a repository, for example https://github.com/owner/repository") + "\n")
	b.WriteString(box(string(m.link), m.width()) + "\n\n")
	b.WriteString(linkHint(string(m.link), m.linkErr) + "\n\n")
	b.WriteString(sDim.Render("Reports are saved to ") + clip(m.set.ReportDir, m.width()-24) + "\n")
	b.WriteString(sDim.Render("Private repository you have access to: Encrypp tries your saved git or GitHub CLI\nlogin first, then asks for an access token."))
	return b.String()
}

// linkHint is the live line under the text box.
func linkHint(text, problem string) string {
	if problem != "" {
		return sWarn.Render("✗ " + problem)
	}
	if strings.TrimSpace(text) == "" {
		return sDim.Render("Waiting for a link")
	}
	repo, err := gitscan.ParseURL(text)
	if err != nil {
		return sWarn.Render("✗ " + linkProblem(err))
	}
	s := "✓ " + repo.Display()
	if repo.Branch != "" {
		s += "  (branch " + repo.Branch + ")"
	}
	return sSel.Render(s)
}

func (m *Model) vScanning() string {
	el := m.now().Sub(m.started)
	if m.kind == KindGitHub {
		stage := m.prog.Get()
		if stage == "" {
			stage = "Checking link"
		}
		return spin[m.frame%len(spin)] + " " + stage + "  " + sDim.Render(clip(m.folder, m.width()-24)) + "\n\n" +
			sDim.Render("Time  ") + dur(el) + "\n\n" +
			buttons([]string{"Cancel"}, 0)
	}
	return spin[m.frame%len(spin)] + " Scanning " + clip(m.folder, m.width()-12) + "\n\n" +
		sDim.Render("Time  ") + dur(el) + "\n\n" +
		buttons([]string{"Cancel"}, 0)
}

func (m *Model) resultTitle() string {
	switch m.run.Status {
	case "done":
		return "Scan complete"
	case "cancelled":
		return "Scan cancelled"
	}
	return "Scan failed"
}

func row(label, value string) string {
	return sDim.Render(fmt.Sprintf("%-20s", label)) + value + "\n"
}

func (m *Model) vResult() string {
	r := m.run
	var b strings.Builder
	what := "Folder"
	if r.Kind == KindGitHub {
		what = "Repository"
	}
	b.WriteString(row(what, clip(r.Folder, m.width()-20)))
	b.WriteString(row("Date", r.Started.Local().Format("2006-01-02 15:04")))
	b.WriteString(row("Time taken", dur(time.Duration(r.DurationMS)*time.Millisecond)))
	switch r.Status {
	case "done":
		b.WriteString("\n")
		b.WriteString(row("Found", sBold.Render(num(r.Total))))
		b.WriteString(row("  code that uses it", num(r.Real)))
		b.WriteString(row("  names in code", num(r.Mentions)))
		b.WriteString(row("Leads", num(r.Leads)))
		b.WriteString(row("Files read", num(r.FilesRead)))
		b.WriteString("\n" + row("Report", clip(r.TextPath, m.width()-20)))
		b.WriteString(row("Full data (JSON)", clip(r.JSONPath, m.width()-20)))
		b.WriteString(row("Spreadsheet (CSV)", clip(r.CSVPath, m.width()-20)))
		b.WriteString(row("Summary (Markdown)", clip(r.MDPath, m.width()-20)))
	case "failed":
		b.WriteString("\n" + sWarn.Render(r.Error) + "\n")
	default:
		b.WriteString("\n" + sDim.Render("Nothing was saved.") + "\n")
	}
	if r.Status == "done" && r.Error != "" {
		b.WriteString("\n" + sWarn.Render(r.Error) + "\n")
	}
	b.WriteString("\n" + buttons(m.resultButtons(), m.btn))
	return b.String()
}

func (m *Model) vHistory() string {
	if len(m.hist) == 0 {
		return sDim.Render("No scans yet. Run one from the menu.")
	}
	room := m.bodyHeight() - 2
	if m.cur < m.top {
		m.top = m.cur
	}
	if m.cur >= m.top+room {
		m.top = m.cur - room + 1
	}
	end := m.top + room
	if end > len(m.hist) {
		end = len(m.hist)
	}
	var b strings.Builder
	b.WriteString(sDim.Render(fmt.Sprintf("  %-17s %-24s %9s  %s", "Date", "Folder", "Found", "Time")) + "\n")
	for i := m.top; i < end; i++ {
		r := m.hist[i]
		found := num(r.Total)
		if r.Status != "done" {
			found = r.Status
		}
		line := fmt.Sprintf("%-17s %-24s %9s  %s", r.Started.Local().Format("2006-01-02 15:04"),
			clip(historyName(r), 24), found, dur(time.Duration(r.DurationMS)*time.Millisecond))
		b.WriteString(pointer(i == m.cur, line) + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func historyName(r Run) string {
	if r.Kind == KindGitHub {
		return r.Folder
	}
	return filepath.Base(r.Folder)
}

func (m *Model) vViewer() string {
	room := m.bodyHeight()
	end := m.vY + room
	if end > len(m.vLines) {
		end = len(m.vLines)
	}
	var b strings.Builder
	w := m.width()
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
		b.WriteString(string(r) + "\n")
	}
	return strings.TrimRight(b.String(), "\n") + "\n" + sDim.Render(fmt.Sprintf("line %d of %d", m.vY+1, len(m.vLines)))
}

func (m *Model) vAbout() string {
	in := m.info
	var b strings.Builder
	b.WriteString(row("Encrypp", in.AppVersion))
	b.WriteString(row("Knowledge data", orDash(in.DataVersion)+" ("+orDash(in.DataSource)+")"))
	if in.Expires != "" {
		b.WriteString(row("Data valid until", in.Expires))
	}
	b.WriteString("\nUpdates\n")
	b.WriteString(sDim.Render("  Data: ") + updateLine(in) + "\n")
	b.WriteString(sDim.Render("  App:  ") + "install a newer build to update the app itself\n")
	b.WriteString("\nHow to use\n")
	b.WriteString(sDim.Render("  1. ") + "Scan → pick the folder of a project, or paste a GitHub link → Run scan\n")
	b.WriteString(sDim.Render("  2. ") + "When it finishes, see the numbers and open the full report\n")
	b.WriteString(sDim.Render("  3. ") + "History keeps every run; Settings changes where reports go\n")
	b.WriteString("\n" + sDim.Render("Encrypp reads code and never runs it. Names written in code are marked as\nlow-confidence; a call to a crypto library is a firm finding."))
	return b.String()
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

func (m *Model) vSettings() string {
	var b strings.Builder
	sync := "Resync data"
	if m.resyncing {
		sync = spin[m.frame%len(spin)] + " Resyncing…"
	}
	b.WriteString(pointer(m.cur == 0, sync) + "\n")
	b.WriteString(pointer(m.cur == 1, "Report folder   "+clip(m.set.ReportDir, m.width()-20)) + "\n\n")
	b.WriteString(row("Knowledge data", orDash(m.info.DataVersion)+" ("+orDash(m.info.DataSource)+")"))
	host := m.info.Host
	if host == "" || strings.HasSuffix(host, ".invalid") {
		host = "not set up in this build"
	}
	b.WriteString(row("Update host", host))
	if m.resyncMsg != "" {
		st := sDim
		if m.resyncBad {
			st = sWarn
		}
		b.WriteString("\n" + st.Render(m.resyncMsg) + "\n")
	}
	if m.note != "" {
		b.WriteString("\n" + sDim.Render(m.note) + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}
