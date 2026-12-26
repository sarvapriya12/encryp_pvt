package commands

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

const unresolvedUsage = `Usage:
  encrypp-inv unresolved <scan.json> [--format text|json]
  encrypp-inv unresolved --scan <dir> [--names] [--format text|json]

Summarize unknown findings from a saved scan by rule and recorded reason, or
rescan a directory offline in memory. With --scan and --names, prints grouped
sanitised unknown algorithm names (from algorithm-name positions only) to
stdout and a privacy notice to stderr. Without --names, prints the existing
rule and reason grouping. No network is read.`

type unresolvedRow struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
	Count  int    `json:"count"`
	First  string `json:"first"`
	file   string
	line   int
}

type unresolvedReport struct {
	Groups []unresolvedRow `json:"groups"`
}

type unresolvedNameRow struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	First string `json:"first"`
	file  string
	line  int
}

type unresolvedNamesReport struct {
	Groups []unresolvedNameRow `json:"groups"`
}

var (
	urlCredsRe = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^/\s?#]*@`)
	blobRe     = regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`)
)

func unresolvedCommand() Command {
	return Command{Name: "unresolved", Summary: "summarize unknown findings in a saved scan or directory", Usage: unresolvedUsage,
		Run: func(ctx context.Context, env *Env, args []string) error {
			fsFlag := flag.NewFlagSet("unresolved", flag.ContinueOnError)
			format := fsFlag.String("format", "text", "text or json")
			scanDir := fsFlag.String("scan", "", "rescan directory offline in memory")
			names := fsFlag.Bool("names", false, "list sanitised raw unknown algorithm names (requires --scan)")
			pos, err := parse(fsFlag, args, unresolvedUsage, env.Stdout)
			if err != nil {
				return err
			}
			if *format != "text" && *format != "json" {
				return usageErrorf("--format must be text or json")
			}
			if *scanDir != "" {
				if len(pos) > 0 {
					return usageErrorf("use <scan.json> or --scan <dir>, not both")
				}
			} else {
				if *names {
					return usageErrorf("--names requires --scan <dir>")
				}
				if len(pos) != 1 {
					return usageErrorf("unresolved needs one scan JSON file or --scan <dir>")
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			var findings []finding.Finding
			if *scanDir != "" {
				findings, err = scanUnresolvedDir(ctx, env, *scanDir)
				if err != nil {
					return err
				}
			} else {
				doc, err := readFindings(env, pos[0])
				if err != nil {
					return usageErrorf("%v", err)
				}
				findings = doc.Findings
			}
			if *names {
				report := summarizeUnresolvedNames(findings)
				fmt.Fprintln(env.Stderr, "notice: output contains text from the scanned source and should not be shared")
				if *format == "json" {
					return encodeUnresolvedJSON(env.Stdout, report)
				}
				for _, row := range report.Groups {
					fmt.Fprintf(env.Stdout, "%d\t%s\t%s\n", row.Count, row.First, row.Name)
				}
				return nil
			}
			report := summarizeUnresolvedRules(findings)
			if *format == "json" {
				return encodeUnresolvedJSON(env.Stdout, report)
			}
			for _, row := range report.Groups {
				fmt.Fprintf(env.Stdout, "%d\t%s\t%s\t%s\n", row.Count, row.Rule, row.First, row.Reason)
			}
			return nil
		}}
}

func scanUnresolvedDir(ctx context.Context, env *Env, dir string) ([]finding.Finding, error) {
	kb, err := knowledge.Load(ActiveKnowledge(env))
	if err != nil {
		return nil, fmt.Errorf("loading knowledge base: %w", err)
	}
	res, err := scan.Run(ctx, dir, kb, scan.DefaultReaders(), scan.Options{Libraries: true})
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, walk.ErrNotDirectory) {
			return nil, usageErrorf("%s", describePathError(dir, err))
		}
		return nil, err
	}
	return res.Document.Findings, nil
}

func summarizeUnresolvedRules(findings []finding.Finding) unresolvedReport {
	report := unresolvedReport{Groups: []unresolvedRow{}}
	index := map[string]int{}
	for _, f := range findings {
		if f.Status != finding.StatusUnknown {
			continue
		}
		key := f.Rule + "\x00" + f.Detail
		loc := fmt.Sprintf("%s:%d", f.File, f.Line)
		if j, ok := index[key]; ok {
			report.Groups[j].Count++
			if earlierLoc(f.File, f.Line, report.Groups[j].file, report.Groups[j].line) {
				report.Groups[j].First = loc
				report.Groups[j].file, report.Groups[j].line = f.File, f.Line
			}
		} else {
			index[key] = len(report.Groups)
			report.Groups = append(report.Groups, unresolvedRow{Rule: f.Rule, Reason: f.Detail, Count: 1, First: loc, file: f.File, line: f.Line})
		}
	}
	sort.Slice(report.Groups, func(i, j int) bool {
		if report.Groups[i].Count != report.Groups[j].Count {
			return report.Groups[i].Count > report.Groups[j].Count
		}
		if report.Groups[i].Rule != report.Groups[j].Rule {
			return report.Groups[i].Rule < report.Groups[j].Rule
		}
		return report.Groups[i].Reason < report.Groups[j].Reason
	})
	return report
}

func summarizeUnresolvedNames(findings []finding.Finding) unresolvedNamesReport {
	report := unresolvedNamesReport{Groups: []unresolvedNameRow{}}
	index := map[string]int{}
	for _, f := range findings {
		if f.Status != finding.StatusUnknown || len(f.UnknownNames) == 0 {
			continue
		}
		loc := fmt.Sprintf("%s:%d", f.File, f.Line)
		for _, raw := range f.UnknownNames {
			name := sanitizeUnknownName(raw)
			if j, ok := index[name]; ok {
				report.Groups[j].Count++
				if earlierLoc(f.File, f.Line, report.Groups[j].file, report.Groups[j].line) {
					report.Groups[j].First = loc
					report.Groups[j].file, report.Groups[j].line = f.File, f.Line
				}
			} else {
				index[name] = len(report.Groups)
				report.Groups = append(report.Groups, unresolvedNameRow{Name: name, Count: 1, First: loc, file: f.File, line: f.Line})
			}
		}
	}
	sort.Slice(report.Groups, func(i, j int) bool {
		if report.Groups[i].Count != report.Groups[j].Count {
			return report.Groups[i].Count > report.Groups[j].Count
		}
		return report.Groups[i].Name < report.Groups[j].Name
	})
	return report
}

func earlierLoc(file string, line int, curFile string, curLine int) bool {
	return file < curFile || (file == curFile && line < curLine)
}

func encodeUnresolvedJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// sanitizeUnknownName enforces printable UTF-8, redacts credentialed URLs and
// long base64/hex blobs, and caps the output at maxUnknownNameLen runes.
func sanitizeUnknownName(raw string) string {
	s := strings.ToValidUTF8(raw, "?")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if !unicode.IsPrint(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	s = b.String()
	if urlCredsRe.MatchString(s) {
		return "<redacted url>"
	}
	s = blobRe.ReplaceAllString(s, "<redacted blob>")
	runes := []rune(s)
	if len(runes) > maxUnknownNameLen {
		return string(runes[:maxUnknownNameLen-3]) + "..."
	}
	return s
}
