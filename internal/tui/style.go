package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

var (
	accent = lipgloss.Color("6")
	dim    = lipgloss.Color("8")
	warn   = lipgloss.Color("3")

	sTitle  = lipgloss.NewStyle().Bold(true).Foreground(accent)
	sDim    = lipgloss.NewStyle().Foreground(dim)
	sSel    = lipgloss.NewStyle().Foreground(accent).Bold(true)
	sBold   = lipgloss.NewStyle().Bold(true)
	sWarn   = lipgloss.NewStyle().Foreground(warn)
	sBtn    = lipgloss.NewStyle().Padding(0, 1)
	sBtnSel = lipgloss.NewStyle().Padding(0, 1).Reverse(true).Bold(true)
)

// buttons draws a row of buttons with one selected.
func buttons(labels []string, sel int) string {
	parts := make([]string, len(labels))
	for i, l := range labels {
		if i == sel {
			parts[i] = sBtnSel.Render(l)
		} else {
			parts[i] = sBtn.Render(l)
		}
	}
	return strings.Join(parts, "  ")
}

// num writes a count with thousands separators.
func num(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// dur writes a time taken in the shortest honest form.
func dur(d time.Duration) string {
	switch {
	case d.Seconds() < 10:
		return fmt.Sprintf("%.1f s", d.Seconds())
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	default:
		return fmt.Sprintf("%d m %02d s", int(d.Minutes()), int(d.Seconds())%60)
	}
}

// clip shortens s to n runes, keeping the end (the end of a path matters most).
func clip(s string, n int) string {
	r := []rune(s)
	if n < 4 || len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n+1:])
}
