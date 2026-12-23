package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	tea "github.com/charmbracelet/bubbletea"

	"encrypinv/internal/selfupdate"
)

// UpdateInfo describes a newer app release the signed release file announced.
type UpdateInfo struct {
	Current, Version, Summary string
	Required                  bool  // the app asks for the update before it is used
	Size                      int64 // bytes to download
	rel                       *selfupdate.Release
}

// Updater is what a Backend offers when the app can update itself. It is a
// separate interface so a Backend without it (tests, scripts) simply never
// shows the update screen.
type Updater interface {
	// CheckUpdate returns the newer release, or nil when this one is current or
	// updating is off. An error means it could not tell and is ignored.
	CheckUpdate(ctx context.Context) (*UpdateInfo, error)
	// ApplyUpdate downloads, verifies and installs the release.
	ApplyUpdate(ctx context.Context, info UpdateInfo, progress func(done, total int64)) error
}

func (c CLI) appUpdater() (*selfupdate.Updater, error) {
	return selfupdate.New(os.Getenv, c.Version)
}

func (c CLI) CheckUpdate(ctx context.Context) (*UpdateInfo, error) {
	u, err := c.appUpdater()
	if u == nil || err != nil {
		return nil, err
	}
	u.CleanLeftovers() // the programs an earlier update moved aside
	rel, err := u.Check(ctx)
	if rel == nil || err != nil {
		return nil, err
	}
	asset, err := rel.AssetFor(u.GOOS, u.GOARCH)
	if err != nil {
		return nil, err
	}
	return &UpdateInfo{Current: c.Version, Version: rel.Version, Summary: rel.Summary, Required: rel.Required, Size: asset.Size, rel: rel}, nil
}

func (c CLI) ApplyUpdate(ctx context.Context, info UpdateInfo, progress func(done, total int64)) error {
	u, err := c.appUpdater()
	if err != nil {
		return err
	}
	if u == nil || info.rel == nil {
		return errors.New("updating is switched off in this build")
	}
	return u.Apply(ctx, info.rel, progress)
}

type (
	updateFoundMsg struct{ info *UpdateInfo }
	updateDoneMsg  struct{ err error }
)

// States of the update screen.
const (
	updReady = iota
	updRunning
	updFailed
)

// updateState is what the update screen needs besides the release itself.
type updateState struct {
	info        *UpdateInfo
	state       int
	err         string
	done, total atomic.Int64
	restart     bool
}

// Restart reports that an update was installed and the app should start again.
func (m *Model) Restart() bool { return m.upd.restart }

// checkUpdate asks, in the background, whether a newer release exists.
func (m *Model) checkUpdate() tea.Cmd {
	u, ok := m.be.(Updater)
	if !ok {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), selfupdate.CheckBudget)
		defer cancel()
		info, _ := u.CheckUpdate(ctx)
		return updateFoundMsg{info}
	}
}

// showUpdate puts the update screen up as soon as a release is known and no
// scan is running; a scan in progress is never interrupted.
func (m *Model) showUpdate() {
	if m.upd.info != nil && m.scr != scUpdate && m.scr != scScanning && !m.resyncing {
		m.scr, m.btn, m.upd.state = scUpdate, 0, updReady
	}
}

func (m *Model) startUpdate() tea.Cmd {
	u, ok := m.be.(Updater)
	if !ok || m.upd.info == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel, m.upd.state, m.upd.err = cancel, updRunning, ""
	m.upd.done.Store(0)
	m.upd.total.Store(m.upd.info.Size)
	info := *m.upd.info
	apply := func() tea.Msg {
		err := u.ApplyUpdate(ctx, info, func(done, total int64) { m.upd.done.Store(done); m.upd.total.Store(total) })
		return updateDoneMsg{err}
	}
	return tea.Batch(apply, tick())
}

func (m *Model) updateDone(err error) tea.Cmd {
	m.cancel = nil
	if err == nil {
		m.upd.restart = true
		return tea.Quit
	}
	m.upd.state, m.upd.err, m.btn = updFailed, err.Error(), 0
	return nil
}

func (m *Model) keyUpdate(k string) tea.Cmd {
	if m.upd.state == updRunning {
		return nil
	}
	switch k {
	case "left", "right", "tab", "shift+tab", "h", "l":
		m.btn = 1 - m.btn
	case "esc", "q":
		return m.updateSecond()
	case "enter":
		if m.btn == 0 {
			return m.startUpdate()
		}
		return m.updateSecond()
	}
	return nil
}

// updateSecond is the second button: quit when the update is required, else
// carry on without it ("Later", or "Continue" after a failed attempt).
func (m *Model) updateSecond() tea.Cmd {
	if m.upd.state == updReady && m.upd.info.Required {
		return tea.Quit
	}
	m.upd.info = nil
	m.scr, m.btn = scMenu, 0
	return nil
}

const mebibyte = 1 << 20

func (m *Model) vUpdate() []string {
	u := m.upd.info
	bw := m.width()
	head := "Update required"
	if !u.Required {
		head = "Update available"
	}
	out := []string{sBrand.Render("[!]") + " " + sBold.Render(head), ""}
	lead := "A new version of Encrypp is ready."
	if u.Required {
		lead += " It is installed before you continue."
	}
	out = append(out, wrap(sText.Render(lead), bw)...)
	out = append(out, "", row("Installed", sBold.Render(u.Current)), row("New version", sBold.Render(u.Version)), row("Download", sBold.Render(fmt.Sprintf("%.1f MB", float64(u.Size)/mebibyte))))
	if u.Summary != "" {
		out = append(out, "")
		out = append(out, wrap(sMuted.Render(u.Summary), bw)...)
	}
	second := "Later"
	if u.Required {
		second = "Quit"
	}
	switch m.upd.state {
	case updRunning:
		done, total := m.upd.done.Load(), max(m.upd.total.Load(), 1)
		pct := fmt.Sprintf("%d%%", min(done*100/total, 100))
		stage := "Downloading..."
		if done >= total {
			stage = "Checking and installing..."
		}
		out = append(out, "", padRight(sText.Render(stage), bw-len(pct))+sMuted.Render(pct), progressBar(bw, float64(done)/float64(total)), "", sMuted.Render("The download is checked against the signed release before anything is replaced."))
	case updFailed:
		out = append(out, "", sProb.Render("The update could not be installed"))
		out = append(out, wrap(sProb.Render(m.upd.err), bw)...)
		out = append(out, "", primary("Try again", true)+"    "+plain("Continue without updating", m.btn == 1))
	default:
		out = append(out, "", primary("Update now", true)+"    "+plain(second, m.btn == 1))
	}
	return out
}

func (m *Model) updateHint() string {
	switch m.upd.state {
	case updRunning:
		return "ctrl+c cancel"
	case updFailed:
		return "←→ switch   enter confirm"
	}
	if m.upd.info != nil && m.upd.info.Required {
		return "←→ switch   enter confirm   esc quit"
	}
	return "←→ switch   enter confirm   esc later"
}

// progressBar is a bar filled to frac (0 to 1).
func progressBar(w int, frac float64) string {
	n := min(max(int(frac*float64(w)), 0), w)
	return fg(ColorProgressFill).Render(strings.Repeat("█", n)) + fg(ColorTrack).Render(strings.Repeat("█", w-n))
}
