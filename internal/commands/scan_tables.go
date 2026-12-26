package commands

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

// The CSV and Markdown reports carry the same rows as the text report, in the
// same order, so the three can be read side by side. Nothing in them depends on
// the time or the machine.

// csvCell guards a cell against being read as a formula by a spreadsheet: file
// paths and names come from the scanned code, which may be hostile.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func findingTriage(f finding.Finding) string {
	if f.Triage == "" {
		return finding.TriageReview
	}
	return f.Triage
}

func findingLocation(f finding.Finding) string {
	if f.Col > 0 {
		return fmt.Sprintf("%s:%d:%d", f.File, f.Line, f.Col)
	}
	return fmt.Sprintf("%s:%d", f.File, f.Line)
}

// writeScanCSV writes one row per finding, with a header row.
func writeScanCSV(w io.Writer, res *scan.Result, showSuppressed bool) error {
	cw := csv.NewWriter(w)
	head := []string{"triage", "file", "line", "col", "status", "finding", "role", "severity", "evidence", "confidence", "flags", "context", "rule"}
	if err := cw.Write(head); err != nil {
		return err
	}
	for _, section := range []string{finding.TriageReview, finding.TriageBackground} {
		for _, f := range weakMentionsLast(res.Document.Findings) {
			if findingTriage(f) != section || (f.Suppressed != nil && !showSuppressed) {
				continue
			}
			col := ""
			if f.Col > 0 {
				col = strconv.Itoa(f.Col)
			}
			row := []string{section, csvCell(f.File), strconv.Itoa(f.Line), col, f.Status, csvCell(describeFinding(f)), f.Role,
				f.Severity, f.Evidence, f.Confidence, csvCell(strings.Join(f.Flags, ",")), csvCell(f.Context), f.Rule}
			if err := cw.Write(row); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

var mdEscape = strings.NewReplacer(`\`, `\\`, "|", `\|`, "`", "\\`", "*", `\*`, "_", `\_`, "<", "&lt;", ">", "&gt;", "[", `\[`, "]", `\]`, "\r", " ", "\n", " ", "\t", " ")

func mdCell(s string) string {
	if s == "" {
		return "-"
	}
	return mdEscape.Replace(s)
}

// mdCode puts a location in a code span, where only the pipe still needs care.
func mdCode(s string) string {
	s = strings.NewReplacer("|", `\|`, "`", "'", "\r", " ", "\n", " ").Replace(s)
	return "`" + s + "`"
}

// writeScanMarkdown writes a short summary and the two tables of the report.
func writeScanMarkdown(w io.Writer, res *scan.Result, showSuppressed bool) error {
	var shown []finding.Finding
	counts := map[string]int{}
	byStatus := map[string]int{}
	for _, f := range weakMentionsLast(res.Document.Findings) {
		if f.Suppressed != nil && !showSuppressed {
			continue
		}
		shown = append(shown, f)
		counts[findingTriage(f)]++
		byStatus[f.Status]++
	}
	var b strings.Builder
	b.WriteString("# Encrypp scan report\n\n")
	fmt.Fprintf(&b, "- Found: **%d**\n", len(shown))
	fmt.Fprintf(&b, "- Review: %d\n- Background inventory: %d\n", counts[finding.TriageReview], counts[finding.TriageBackground])
	fmt.Fprintf(&b, "- Resolved: %d, unknown: %d, ambiguous: %d\n", byStatus[finding.StatusResolved], byStatus[finding.StatusUnknown], byStatus[finding.StatusAmbiguous])
	fmt.Fprintf(&b, "- Files read: %d\n\n", res.Stats.FilesRead)
	b.WriteString("Status: **resolved** means the algorithm is known; **unknown** means the code does not say; **ambiguous** means more than one candidate. ")
	b.WriteString("Encrypp lists what it finds. It does not decide for you.\n")
	for _, section := range []struct{ name, triage string }{{"Review", finding.TriageReview}, {"Background inventory", finding.TriageBackground}} {
		fmt.Fprintf(&b, "\n## %s\n\n", section.name)
		if counts[section.triage] == 0 {
			b.WriteString("None.\n")
			continue
		}
		b.WriteString("| Location | Status | Finding | Role | Evidence | Confidence | Rule |\n|---|---|---|---|---|---|---|\n")
		for _, f := range shown {
			if findingTriage(f) != section.triage {
				continue
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", mdCode(findingLocation(f)), mdCell(f.Status), mdCell(describeFinding(f)),
				mdCell(f.Role), mdCell(f.Evidence), mdCell(f.Confidence), mdCell(f.Rule))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
