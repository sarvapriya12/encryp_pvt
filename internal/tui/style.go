package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// The approved palette (docs/design/final-ui/theme.json). They are RGB values;
// on a terminal without true colour the style library picks the nearest colour
// it can show.
const (
	ColorBackground   = "#171717" // the whole canvas
	ColorRaised       = "#1D1D1C" // header, footer, the input box
	ColorTrack        = "#232323" // the empty part of the progress bar
	ColorDivider      = "#3A3A36" // thin lines
	ColorText         = "#F0EFE3"
	ColorMuted        = "#A3A39A"
	ColorPrimary      = "#92A9D8" // the fill of the main button
	ColorPrimaryText  = "#171717" // the label on the main button
	ColorBrand        = "#6E93FF" // the name, the selection, small accents
	ColorSelected     = "#1E2947" // the surface behind the selected line
	ColorRecognized   = "#85C9A5" // "Repository URL recognized"
	ColorProgressFill = "#F0EFE3"
	ColorCat          = "#F0EFE3"
	// ColorProblem is for errors and refusals. The design has no colour for
	// them; this warm amber is the one addition.
	ColorProblem = "#D9A55B"
)

func fg(c string) lipgloss.Style { return lipgloss.NewStyle().Foreground(lipgloss.Color(c)) }

var (
	sText  = fg(ColorText)
	sMuted = fg(ColorMuted)
	sBrand = fg(ColorBrand).Bold(true)
	sBold  = fg(ColorText).Bold(true)
	sOK    = fg(ColorRecognized).Bold(true)
	sProb  = fg(ColorProblem)
	sLine  = fg(ColorDivider)
	sPrim  = lipgloss.NewStyle().Background(lipgloss.Color(ColorPrimary)).Foreground(lipgloss.Color(ColorPrimaryText)).Bold(true)
	sOff   = lipgloss.NewStyle().Background(lipgloss.Color(ColorDivider)).Foreground(lipgloss.Color(ColorMuted)).Bold(true)
	sSel   = lipgloss.NewStyle().Background(lipgloss.Color(ColorSelected)).Foreground(lipgloss.Color(ColorBrand)).Bold(true)
)

const reset = "\x1b[0m"

// exact repairs the one approved colour the style library writes a step low:
// it turns #1E2947 into 30;40;71 instead of 30;41;71.
var exact = strings.NewReplacer("38;2;30;40;71", "38;2;30;41;71", "48;2;30;40;71", "48;2;30;41;71")

// opener is the escape code that turns on background colour c ("" when the
// terminal shows no colour).
func opener(c string) string {
	s := lipgloss.NewStyle().Background(lipgloss.Color(c)).Render("x")
	return s[:strings.Index(s, "x")]
}

// paint puts line on background colour (the code opener returned) across
// width w. Styled pieces end with a reset, which would drop the background, so
// it is switched on again after each one. Without colour the line is left alone.
func paint(line, open string, w int) string {
	if open == "" {
		return line
	}
	pad := max(0, w-lipgloss.Width(line))
	return open + strings.ReplaceAll(line, reset, reset+open) + strings.Repeat(" ", pad) + reset
}

// primary is the main button: muted blue, dark label, square.
func primary(label string, enabled bool) string {
	if !enabled {
		return sOff.Render(" [ " + label + " ] ")
	}
	return sPrim.Render(" [ " + label + " ] ")
}

// plain is a button without a fill. The one with the keyboard focus gets a
// "> " in front.
func plain(label string, focus bool) string {
	if focus {
		return sBrand.Render("> " + label)
	}
	return sBold.Render(label)
}

// rule is a thin line across w columns.
func rule(w int) string { return sLine.Render(strings.Repeat("─", max(0, w))) }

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
