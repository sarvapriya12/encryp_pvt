package commands

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/score"
)

const scoreUsage = `Usage: encrypp-inv score --truth <dir> --findings <file.json> [flags]

Scores a findings file (schema encryp-inv/findings/v1; legacy v0 is accepted)
against the labelled corpus: one <dir>/<language>/ground_truth.jsonl per directory.
Finding paths must be relative to the truth directory, for example python/app/x.py.

Flags:
  --truth <dir>        corpus directory holding the ground_truth.jsonl files (required)
  --findings <file>    findings file, or - for standard input (required)
  --json               print the report as JSON
  --lenient            allow 3 lines of tolerance instead of 0 (strict is the headline number)
  --details            also list missed cases and false positives (text output)
  --bootstrap <n>      add 95% bootstrap intervals from n resamples (default 0 = off)
  --seed <n>           seed for the bootstrap (default 1)

The report is exit code 0 whatever the scores are. Invalid input exits 2.`

// lenientTolerance is the line tolerance of --lenient; strict is 0.
const lenientTolerance = 3

func scoreCommand() Command {
	return Command{
		Name: "score", Summary: "score a findings file against the labelled corpus", Usage: scoreUsage,
		Run: func(ctx context.Context, env *Env, args []string) error {
			fs := flag.NewFlagSet("score", flag.ContinueOnError)
			truth := fs.String("truth", "", "corpus directory")
			findings := fs.String("findings", "", "findings file, or - for stdin")
			asJSON := fs.Bool("json", false, "print JSON")
			lenient := fs.Bool("lenient", false, "allow 3 lines of tolerance")
			details := fs.Bool("details", false, "list misses and false positives")
			boot := fs.Int("bootstrap", 0, "bootstrap resamples")
			seed := fs.Int64("seed", 1, "bootstrap seed")
			pos, err := parse(fs, args, scoreUsage, env.Stdout)
			if err != nil {
				return err
			}
			if len(pos) > 0 {
				return usageErrorf("score takes no positional arguments, got %q", pos[0])
			}
			if *truth == "" || *findings == "" {
				return usageErrorf("score needs --truth <dir> and --findings <file>")
			}
			if *boot < 0 || *boot > maxBootstrapLimit {
				return usageErrorf("--bootstrap must be between 0 and 100000")
			}

			t, err := score.LoadTruth(os.DirFS(*truth))
			if err != nil {
				return usageErrorf("%v", err)
			}
			doc, err := readFindings(env, *findings)
			if err != nil {
				return usageErrorf("%v", err)
			}
			// Dependency declarations are leads, not operations, but the corpus
			// labels them. They join the scored set after the file was validated.
			for _, l := range doc.Leads {
				if l.Algorithm != "" {
					doc.Findings = append(doc.Findings, finding.Finding{File: l.File, Line: l.Line, Algorithm: l.Algorithm,
						Primitive: "library", Evidence: "mentioned", Status: finding.StatusResolved, Rule: "mention.dependency"})
				}
			}
			kb, err := knowledge.Load(ActiveKnowledge(env))
			if err != nil {
				return fmt.Errorf("loading knowledge base: %w", err)
			}
			opt := score.Options{Resolver: score.KBResolver{KB: kb}, Bootstrap: *boot, Seed: *seed}
			if *lenient {
				opt.LineTolerance = lenientTolerance
			}
			rep, err := score.Score(t, doc, opt)
			if err != nil {
				return usageErrorf("%v", err)
			}
			if *asJSON {
				return rep.WriteJSON(env.Stdout)
			}
			return rep.WriteText(env.Stdout, *details)
		},
	}
}

func readFindings(env *Env, name string) (*finding.Document, error) {
	var r io.Reader
	if name == "-" {
		r = env.Stdin
	} else {
		f, err := os.Open(name)
		if err != nil {
			return nil, fmt.Errorf("cannot open findings file: %w", err)
		}
		defer f.Close()
		r = f
	}
	return finding.Decode(r)
}
