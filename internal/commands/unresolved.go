package commands

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"sort"
)

const unresolvedUsage = `Usage: encryp-inv unresolved <scan.json> [--format text|json]

Summarize unknown findings from a saved scan by rule and recorded reason. The
scan JSON does not retain every source algorithm name, so this view does not
recover names that were deliberately omitted for privacy. No network is read.`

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

func unresolvedCommand() Command {
	return Command{Name: "unresolved", Summary: "summarize unknown findings in a saved scan", Usage: unresolvedUsage,
		Run: func(ctx context.Context, env *Env, args []string) error {
			fs := flag.NewFlagSet("unresolved", flag.ContinueOnError)
			format := fs.String("format", "text", "text or json")
			pos, err := parse(fs, args, unresolvedUsage, env.Stdout)
			if err != nil {
				return err
			}
			if len(pos) != 1 {
				return usageErrorf("unresolved needs one scan JSON file")
			}
			if *format != "text" && *format != "json" {
				return usageErrorf("--format must be text or json")
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			doc, err := readFindings(env, pos[0])
			if err != nil {
				return usageErrorf("%v", err)
			}
			report := unresolvedReport{Groups: []unresolvedRow{}}
			index := map[string]int{}
			for _, f := range doc.Findings {
				if f.Status != "unknown" {
					continue
				}
				key := f.Rule + "\x00" + f.Detail
				loc := fmt.Sprintf("%s:%d", f.File, f.Line)
				if j, ok := index[key]; ok {
					report.Groups[j].Count++
					if f.File < report.Groups[j].file || f.File == report.Groups[j].file && f.Line < report.Groups[j].line {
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
			if *format == "json" {
				enc := json.NewEncoder(env.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(report)
			}
			for _, row := range report.Groups {
				fmt.Fprintf(env.Stdout, "%d\t%s\t%s\t%s\n", row.Count, row.Rule, row.First, row.Reason)
			}
			return nil
		}}
}
