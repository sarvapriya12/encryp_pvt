package tui

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	tea "github.com/charmbracelet/bubbletea"

	"encrypinv/internal/gitscan"
)

// KindGitHub marks a run that scanned a GitHub repository by link.
const KindGitHub = "github"

// LinkRequest is a scan of a GitHub repository.
type LinkRequest struct {
	URL   string
	Token string // a personal access token the user pasted; used for this one scan, never kept
}

// Progress is how far a scan is: the stage of a link scan, and the files read.
// The scan runs on its own goroutine and the screen reads it, so access is
// locked or atomic.
type Progress struct {
	mu          sync.Mutex
	s           string
	done, total atomic.Int64 // files read: set by the scanner, read by the screen
}

// SetCount records how far the scanner is (steps done of total).
func (p *Progress) SetCount(done, total int) {
	if p == nil {
		return
	}
	p.total.Store(int64(total))
	p.done.Store(int64(done))
}

// Fraction is how much of the scan is done, from 0 to 1; known is false until
// the scanner has said how much there is to do.
func (p *Progress) Fraction() (frac float64, known bool) {
	if p == nil {
		return 0, false
	}
	total := p.total.Load()
	if total <= 0 {
		return 0, false
	}
	return min(1, float64(p.done.Load())/float64(total)), true
}

type progressKey struct{}

// WithProgress lets a backend find the Progress of the scan it runs.
func WithProgress(ctx context.Context, p *Progress) context.Context {
	return context.WithValue(ctx, progressKey{}, p)
}

// ProgressFrom is the Progress of the scan a context belongs to; nil outside a scan.
func ProgressFrom(ctx context.Context) *Progress {
	p, _ := ctx.Value(progressKey{}).(*Progress)
	return p
}

func (p *Progress) Set(s string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.s = s
	p.mu.Unlock()
}

func (p *Progress) Get() string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.s
}

// AuthNeededError is returned by ScanLink when the repository needs a login
// the app does not have. The screen then asks for a token.
type AuthNeededError struct {
	Rejected bool // a token was given and GitHub refused it
	Msg      string
}

func (e *AuthNeededError) Error() string { return e.Msg }

// keyLink applies a key to the text boxes of the link screen.
func (m *Model) keyLink(v tea.KeyMsg) tea.Cmd {
	switch v.Type {
	case tea.KeyCtrlC:
		return tea.Quit
	case tea.KeyEsc:
		if m.linkStage == stageToken {
			m.token, m.linkStage, m.linkErr = nil, stageLink, ""
			return nil
		}
		m.cur, m.scr = 1, scSource
		return nil
	case tea.KeyEnter:
		return m.submitLink()
	case tea.KeyBackspace:
		if m.linkStage == stageToken {
			m.token = dropLast(m.token)
		} else {
			m.link = dropLast(m.link)
		}
		m.linkErr = ""
	case tea.KeyCtrlU:
		if m.linkStage == stageToken {
			m.token = nil
		} else {
			m.link = nil
		}
		m.linkErr = ""
	case tea.KeyRunes, tea.KeySpace:
		rs := v.Runes
		if v.Type == tea.KeySpace && len(rs) == 0 {
			rs = []rune{' '}
		}
		m.addText(rs)
		m.linkErr = ""
	}
	return nil
}

func dropLast(r []rune) []rune {
	if len(r) == 0 {
		return r
	}
	return r[:len(r)-1]
}

// addText appends typed or pasted text, leaving out control characters (a
// pasted newline must not submit anything).
func (m *Model) addText(rs []rune) {
	box := &m.link
	if m.linkStage == stageToken {
		box = &m.token
	}
	for _, r := range rs {
		if r < ' ' || r == 0x7f || len(*box) >= maxLinkRunes {
			continue
		}
		*box = append(*box, r)
	}
}

func (m *Model) submitLink() tea.Cmd {
	if m.linkStage == stageToken {
		tok := strings.TrimSpace(string(m.token))
		if !gitscan.ValidToken(tok) {
			m.linkErr = "That does not look like a GitHub token. Paste it again, without spaces."
			return nil
		}
		m.token = nil
		return m.startLink(tok)
	}
	if _, err := gitscan.ParseURL(string(m.link)); err != nil {
		m.linkErr = linkProblem(err)
		return nil
	}
	return m.startLink("")
}

// linkProblem is the reason a link was refused, without the technical prefix.
func linkProblem(err error) string {
	return strings.TrimPrefix(err.Error(), gitscan.ErrBadLink.Error()+": ")
}

// startLink starts the check, clone and scan of the link in the box.
func (m *Model) startLink(token string) tea.Cmd {
	link := strings.TrimSpace(string(m.link))
	repo, err := gitscan.ParseURL(link)
	if err != nil {
		m.linkErr = linkProblem(err)
		return nil
	}
	m.kind, m.folder = KindGitHub, repo.Display()
	prog := &Progress{}
	prog.Set("Checking link")
	m.prog = prog
	return m.launch(func(ctx context.Context, be Backend, base string) (Run, error) {
		return be.ScanLink(ctx, LinkRequest{URL: link, Token: token}, base, prog)
	})
}

// needsToken handles a scan that stopped because a login is needed: it goes
// back to the link screen with the token box open.
func (m *Model) needsToken(err error) bool {
	var an *AuthNeededError
	if !errors.As(err, &an) {
		return false
	}
	m.scr, m.linkStage, m.token, m.linkErr = scLink, stageToken, nil, an.Msg
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	return true
}
