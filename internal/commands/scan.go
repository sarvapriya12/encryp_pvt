package commands

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/config"
	"encrypinv/internal/core/export"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/suppress"
	"encrypinv/internal/core/walk"
	"encrypinv/internal/utils"
)

const scanUsage = `Usage: encrypp-inv scan [<path>] [flags]

Scan a repository (default path: current directory) and report where
cryptography is used. Nothing in the repository is executed. Every finding is
resolved (the algorithm is known), ambiguous (candidates are listed) or unknown
(the expression is shown); an unknown is never a guess. Evidence is called for
a bound API call and mentioned for a bare name (name mentions are always
read; they are background, low confidence; --mentions=false turns them off).

Flags:
  --format <f>          text (default): Review and Background inventory; json: the
                        findings document (schema encryp-inv/findings/v1);
                        csv: one row per finding; md: a short Markdown report;
                        sarif: SARIF 2.1.0; cbom: CycloneDX 1.7
  --view <v>            text sections: all (default), review, background;
                        JSON, SARIF and CBOM always retain all findings
  --policy <profile>    policy profile for dated verdicts (default nist, or the
                        one named in .encryp.yml)
  --as-of <date>        apply the policy as of YYYY-MM-DD (default today)
  --include-unverified  also apply rules and facts not confirmed against a
                        primary document
  --evidence-dir <dir>  raise a finding to "verified" when an evidence file in
                        <dir> proves its function for the exact bytes of the
                        file. Evidence files are not signed: pointing at a
                        directory is trusting whoever wrote it
  --verify-with <file>  run this proof engine on candidate functions. Unlike the
                        rest of scan this hands the repository to another
                        program, whose Go front end runs the Go tool chain on
                        the scanned code. Off unless given; never taken from PATH
  --output <file>       write the report to a file instead of standard output
  --text-report <file>  also write the readable text report to <file> (used when --format is not text)
  --csv-report <file>   also write the CSV report to <file>
  --md-report <file>    also write the Markdown report to <file>
  --fail-on <level>     exit 1 when findings reach a level: none (default), weak
                        (resolved findings flagged weak or deprecated), quantum
                        (those plus quantum-vulnerable). Flags come from the
                        facts of the matched entity and from the policy rules
                        in force on the --as-of date (a key below a size floor
                        is weak); findings in test or vendored code do not count
  --path-prefix <p>     put <p>/ in front of every finding path
  --rel-to <dir>        make finding paths relative to <dir>, an ancestor of the
                        scanned path (scan D:\corpus\python --rel-to D:\corpus
                        reports python/app/x.py); not with --path-prefix
  --composite parts|primary
                        parts (default): SHA256withRSA gives one finding per
                        component (RSA and SHA-256); primary: only the RSA one
  --mentions            report names written in identifiers and strings that no
                        binding nominated (evidence mentioned, confidence low,
                        background); on by default, --mentions=false to turn off
  --no-signals          do not report signals: findings flagged missing-crypto or
                        insecure-config ("possible missing protection", "possible
                        insecure configuration": plain http:// endpoints, disabled
                        TLS verification, deprecated protocol versions, JWT alg
                        none, ...). Signals are candidates with evidence and a
                        confidence, never facts, and are separate from the
                        algorithm findings
  --no-resolve          do not look through one-hop wrappers, constants of other
                        files or config keys (each file is then read once)
  --no-libraries        omit crypto-library import leads for files without a
                        classified call (the lead fallback is on by default)
  --config <file>       the user's declarations (default: .encryp.yml in the
                        scanned directory, if present): wrappers, extra bindings,
                        ignore paths, policy. A malformed file is a usage error
                        (exit 2) with the line number
  --no-config           do not read .encryp.yml
  --suppressions <file> suppressions file (default: .encrypinv-suppressions in the
                        scanned directory, if present); one "<path pattern> <rule>
                        -- <reason>" per line
  --baseline <file>     findings whose fingerprint is in this file are suppressed
                        ("accepted in the baseline")
  --write-baseline <f>  write the fingerprints of the current findings to <f> and
                        exit 0 (not with --baseline in the same run)
  --no-suppress         ignore inline comments, the suppressions file and the
                        baseline
  --show-suppressed     list suppressed findings in the text report (JSON always
                        includes them, with their reason)
  --show-trace          print each finding's bounded source path in text output;
                        JSON always includes trace evidence and trace_status
  --show-coverage       list every file with a coverage gap in text output;
                        the default text view shows counts by reason
  --stats               print the run statistics on standard error (json format)
  --workers N           files read at once (default: CPU count, at most 8); the
                        output does not depend on it
  --max-size BYTES      size cap in bytes (default: 1 MiB; -1 disables it)
  --no-git              do not use 'git ls-files'; use the built-in .gitignore matcher
  --no-ignore           ignore no ignore files at all (still skips .git)
  --follow-symlinks     follow symlinks that stay inside the path

Suppressed findings (a comment "encrypp-inv:ignore <rule> -- <reason>" on the line
or the line above, a suppressions-file line, or a baseline entry) are never
removed: they stay in the JSON with a "suppressed" marker and their reason, and
are only left out of the --fail-on count.

Files whose language has no reader are skipped and counted.
Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage error, 3 runtime error.`

const defaultPolicy = "nist"

func scanCommand() Command {
	return Command{
		Name: "scan", Summary: "scan a repository and report where cryptography is used", Usage: scanUsage,
		Run: runScan,
	}
}

// scanFlags holds the value of every flag of scan, after parsing and checking,
// and the path to scan.
type scanFlags struct {
	format, view, policy, asOf            string
	includeUnverified                     bool
	evidenceDir, verifyWith, output       string
	failOn, prefix, relTo, composite      string
	mentions, stats, noSignals            bool
	noResolve, noLibraries                bool
	cfgPath                               string
	noConfig                              bool
	suppPath, baselinePath, writeBaseline string
	textReport, csvReport, mdReport       string
	noSuppress, showSuppressed            bool
	showTrace, showCoverage               bool
	workers                               int
	maxSize                               int64
	noGit, noIgnore, follow               bool
	root                                  string
	day                                   time.Time // the date the policy is applied
}

func runScan(ctx context.Context, env *Env, args []string) error {
	f, err := parseScanFlags(env, args)
	if err != nil {
		return err
	}
	kb, err := knowledge.Load(ActiveKnowledge(env))
	if err != nil {
		return fmt.Errorf("loading knowledge base: %w", err)
	}
	if len(kb.Bindings()) == 0 {
		fmt.Fprintln(env.Stderr, "warning: the knowledge base has no library bindings, so nothing can be reported")
	}
	if f.writeBaseline != "" && f.baselinePath != "" {
		return usageErrorf("use --baseline or --write-baseline, not both")
	}
	if f.noConfig && f.cfgPath != "" {
		return usageErrorf("use --config or --no-config, not both")
	}
	opts, err := f.options(env, kb)
	if err != nil {
		return err
	}
	profile, err := f.policyProfile(kb, opts)
	if err != nil {
		return err
	}
	res, err := scan.Run(ctx, f.root, kb, scan.DefaultReaders(), opts)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, walk.ErrNotDirectory) {
			return usageErrorf("%s", describePathError(f.root, err))
		}
		return err
	}
	res.Stats.Policy = profile
	advise.Apply(kb, res.Document.Findings, advise.Options{Profile: profile, AsOf: f.day, IncludeUnverified: f.includeUnverified})
	if err := applyProofs(ctx, env, kb, f.root, f.prefix, f.evidenceDir, f.verifyWith, res.Document.Findings); err != nil {
		return err
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(env.Stderr, "warning: %s\n", w)
	}
	if err := f.writeReport(env, kb, res); err != nil {
		return err
	}
	for _, extra := range [][2]string{{"text", f.textReport}, {"csv", f.csvReport}, {"md", f.mdReport}} {
		if extra[1] == "" {
			continue
		}
		t := *f
		t.format, t.output, t.stats = extra[0], extra[1], false
		if err := t.writeReport(env, kb, res); err != nil {
			return err
		}
	}
	if f.writeBaseline != "" {
		return f.writeBaselineFile(env, res)
	}
	if n := scan.FailOn(res.Document.Findings, f.failOn); n > 0 {
		return &FindingsError{Msg: fmt.Sprintf("%d finding(s) at or above --fail-on %s", n, f.failOn)}
	}
	return nil
}

// parseScanFlags reads and checks the flags and the path. Every usage error is
// found here, before anything is loaded.
func parseScanFlags(env *Env, args []string) (*scanFlags, error) {
	f := &scanFlags{}
	fset := flag.NewFlagSet("scan", flag.ContinueOnError)
	fset.StringVar(&f.format, "format", "text", "text, json, csv, md, sarif or cbom")
	fset.StringVar(&f.view, "view", "all", "text sections: all, review or background")
	fset.StringVar(&f.policy, "policy", "", "policy profile for verdicts (default nist)")
	fset.StringVar(&f.asOf, "as-of", "", "date the policy is applied, YYYY-MM-DD")
	fset.BoolVar(&f.includeUnverified, "include-unverified", false, "apply rules not confirmed against a primary document")
	fset.StringVar(&f.evidenceDir, "evidence-dir", "", "directory of proof evidence files")
	fset.StringVar(&f.verifyWith, "verify-with", "", "proof engine binary to run")
	fset.StringVar(&f.output, "output", "", "write the report to a file")
	fset.StringVar(&f.textReport, "text-report", "", "also write the readable text report to a file")
	fset.StringVar(&f.csvReport, "csv-report", "", "also write the CSV report to a file")
	fset.StringVar(&f.mdReport, "md-report", "", "also write the Markdown report to a file")
	fset.StringVar(&f.failOn, "fail-on", scan.FailNone, "none, weak or quantum")
	fset.StringVar(&f.prefix, "path-prefix", "", "prefix for finding paths")
	fset.StringVar(&f.relTo, "rel-to", "", "make finding paths relative to this directory")
	fset.StringVar(&f.composite, "composite", scan.CompositeParts, "parts or primary")
	fset.BoolVar(&f.mentions, "mentions", true, "report whole-name mentions")
	fset.BoolVar(&f.stats, "stats", false, "print statistics on stderr")
	fset.BoolVar(&f.noSignals, "no-signals", false, "do not report missing-crypto and insecure-config signals")
	fset.BoolVar(&f.noResolve, "no-resolve", false, "do not look through wrappers, constants and config keys")
	fset.BoolVar(&f.noLibraries, "no-libraries", false, "do not report imports of crypto libraries whose calls were not classified")
	fset.StringVar(&f.cfgPath, "config", "", "path of the .encryp.yml file")
	fset.BoolVar(&f.noConfig, "no-config", false, "do not read .encryp.yml")
	fset.StringVar(&f.suppPath, "suppressions", "", "path of the suppressions file")
	fset.StringVar(&f.baselinePath, "baseline", "", "baseline file of accepted findings")
	fset.StringVar(&f.writeBaseline, "write-baseline", "", "write a baseline file")
	fset.BoolVar(&f.noSuppress, "no-suppress", false, "ignore every suppression")
	fset.BoolVar(&f.showSuppressed, "show-suppressed", false, "list suppressed findings in the text report")
	fset.BoolVar(&f.showTrace, "show-trace", false, "print source paths in the text report")
	fset.BoolVar(&f.showCoverage, "show-coverage", false, "list every file with a coverage gap")
	fset.IntVar(&f.workers, "workers", 0, "files read at once")
	fset.Int64Var(&f.maxSize, "max-size", 0, "size cap in bytes")
	fset.BoolVar(&f.noGit, "no-git", false, "do not use git")
	fset.BoolVar(&f.noIgnore, "no-ignore", false, "ignore no ignore files")
	fset.BoolVar(&f.follow, "follow-symlinks", false, "follow symlinks inside the path")
	pos, err := parse(fset, args, scanUsage, env.Stdout)
	if err != nil {
		return nil, err
	}
	if len(pos) > 1 {
		return nil, usageErrorf("scan takes one path, got %d", len(pos))
	}
	switch f.format {
	case "text", "json", "csv", "md", "sarif", "cbom":
	default:
		return nil, usageErrorf("--format must be text, json, csv, md, sarif or cbom, got %q", f.format)
	}
	if f.view != "all" && f.view != "review" && f.view != "background" {
		return nil, usageErrorf("--view must be all, review or background, got %q", f.view)
	}
	f.day = time.Now().UTC()
	if f.asOf != "" {
		d, err := time.Parse("2006-01-02", f.asOf)
		if err != nil {
			return nil, usageErrorf("--as-of must be a date YYYY-MM-DD, got %q", f.asOf)
		}
		f.day = d
	}
	switch f.failOn {
	case scan.FailNone, scan.FailWeak, scan.FailQuantum:
	default:
		return nil, usageErrorf("--fail-on must be none, weak or quantum, got %q", f.failOn)
	}
	switch f.composite {
	case scan.CompositeParts, scan.CompositePrimary:
	default:
		return nil, usageErrorf("--composite must be parts or primary, got %q", f.composite)
	}
	if f.workers < 0 {
		return nil, usageErrorf("--workers must not be negative")
	}
	if f.maxSize < -1 {
		return nil, usageErrorf("--max-size must be -1, 0 or a size in bytes")
	}
	if f.prefix != "" && f.relTo != "" {
		return nil, usageErrorf("use --path-prefix or --rel-to, not both")
	}
	if f.prefix != "" && !scan.ValidPrefix(f.prefix) {
		return nil, usageErrorf("--path-prefix must be a relative path without .. (got %q)", f.prefix)
	}
	f.root = "."
	if len(pos) == 1 {
		f.root = pos[0]
	}
	if f.relTo != "" {
		p, err := prefixRelTo(f.root, f.relTo)
		if err != nil {
			return nil, usageErrorf("%v", err)
		}
		f.prefix = p
	}
	return f, nil
}

// options builds the scan options: the flags, the .encryp.yml file, the
// suppression and baseline files.
func (f *scanFlags) options(env *Env, kb *knowledge.KB) (scan.Options, error) {
	opts := scan.Options{
		Workers: f.workers, PathPrefix: f.prefix, Composite: f.composite, Mentions: f.mentions, NoSignals: f.noSignals,
		NoResolve: f.noResolve, Libraries: !f.noLibraries,
		Walk:     walk.Options{MaxFileSize: f.maxSize, FollowSymlinks: f.follow, NoIgnore: f.noIgnore},
		Progress: env.Progress,
	}
	if !f.noConfig {
		path, explicit := f.cfgPath, f.cfgPath != ""
		if !explicit {
			if p, ok := config.Find(f.root); ok {
				if outsideLink(f.root, p) {
					fmt.Fprintf(env.Stderr, "warning: ignoring %s: symlink resolves outside the scan root\n", filepath.Base(p))
				} else {
					path = p
				}
			}
		}
		if path != "" {
			cfg, err := config.Load(path, kb)
			switch {
			case err == nil:
				opts.Config = cfg
			case errors.Is(err, fs.ErrNotExist):
				return scan.Options{}, usageErrorf("--config %s does not exist", path)
			default:
				var ce *config.Error
				if errors.As(err, &ce) {
					return scan.Options{}, usageErrorf("%s", ce.Error())
				}
				return scan.Options{}, fmt.Errorf("reading %s: %w", path, err)
			}
		}
	}
	if !f.noSuppress {
		opts.Suppress.Inline = true
		sp, explicit := f.suppPath, f.suppPath != ""
		if !explicit {
			p := filepath.Join(f.root, suppress.IgnoreFileName)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				if outsideLink(f.root, p) {
					fmt.Fprintf(env.Stderr, "warning: ignoring %s: symlink resolves outside the scan root\n", suppress.IgnoreFileName)
				} else {
					sp = p
				}
			}
		}
		if sp != "" {
			data, tooLarge, err := utils.ReadCapped(sp, 1<<20)
			if err != nil {
				return scan.Options{}, usageErrorf("cannot read the suppressions file: %v", err)
			}
			if tooLarge {
				return scan.Options{}, usageErrorf("the suppressions file is larger than %d bytes", 1<<20)
			}
			rules, err := suppress.ParseIgnoreFile(filepath.Base(sp), data)
			if err != nil {
				return scan.Options{}, usageErrorf("%v", err)
			}
			opts.Suppress.Rules, opts.Suppress.RulesSrc = rules, filepath.Base(sp)
		}
		if f.baselinePath != "" {
			data, err := os.ReadFile(f.baselinePath)
			if err != nil {
				return scan.Options{}, usageErrorf("cannot read the baseline: %v", err)
			}
			b, err := suppress.ParseBaseline(filepath.Base(f.baselinePath), data)
			if err != nil {
				return scan.Options{}, usageErrorf("%v", err)
			}
			opts.Suppress.Baseline, opts.Suppress.BaselineSrc = b, filepath.Base(f.baselinePath)
		}
	}
	if f.noGit {
		opts.Walk.Git = walk.GitOff
	}
	return opts, nil
}

// policyProfile is the policy to apply: the flag wins over .encryp.yml, which
// wins over the default.
func (f *scanFlags) policyProfile(kb *knowledge.KB, opts scan.Options) (string, error) {
	profile := f.policy
	if profile == "" && opts.Config != nil {
		profile = opts.Config.Policy
	}
	if profile == "" {
		profile = defaultPolicy
	}
	if _, ok := kb.Profile(profile); !ok {
		return "", usageErrorf("unknown policy %q (known: %s)", profile, strings.Join(kb.Profiles(), ", "))
	}
	return profile, nil
}

// writeReport writes the report in the format asked for, to the output file or
// standard output, and the statistics if they were asked for.
func (f *scanFlags) writeReport(env *Env, kb *knowledge.KB, res *scan.Result) error {
	var err error
	var out io.Writer = env.Stdout
	var file *os.File
	if f.output != "" {
		file, err = createRegular(f.output)
		if err != nil {
			return fmt.Errorf("cannot write the report: %w", err)
		}
		out = file
	}
	var werr error
	switch f.format {
	case "json":
		werr = finding.Encode(out, res.Document)
	case "sarif":
		var dropped int
		dropped, werr = export.SARIF(out, res.Document, env.Version)
		if dropped > 0 {
			fmt.Fprintf(env.Stderr, "warning: SARIF holds at most %d results; %d of the least severe were left out\n", export.MaxSARIFResults, dropped)
		}
	case "cbom":
		werr = export.CBOM(out, kb, res.Document, env.Version)
	case "csv":
		werr = writeScanCSV(out, res, f.showSuppressed)
	case "md":
		werr = writeScanMarkdown(out, res, f.showSuppressed)
	default:
		werr = writeScanTextViewOptions(out, res, f.showSuppressed, f.view, f.showTrace, f.showCoverage)
	}
	if file != nil {
		if cerr := file.Close(); werr == nil {
			werr = cerr
		}
	}
	if werr != nil {
		return fmt.Errorf("writing the report: %w", werr)
	}
	if file != nil {
		fmt.Fprintf(env.Stderr, "wrote %d findings to %s\n", res.Stats.Total, f.output)
	}
	if f.stats {
		writeScanStats(env.Stderr, res.Stats)
		for _, u := range res.Stats.UnusedSuppressions {
			fmt.Fprintf(env.Stderr, "unused suppression: %s\n", u)
		}
	}
	return nil
}

// writeBaselineFile writes the baseline of the current findings.
func (f *scanFlags) writeBaselineFile(env *Env, res *scan.Result) error {
	bf, err := createRegular(f.writeBaseline)
	if err != nil {
		return fmt.Errorf("cannot write the baseline: %w", err)
	}
	b := suppress.NewBaseline(res.Document.Findings)
	werr := b.Write(bf)
	if cerr := bf.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("writing the baseline: %w", werr)
	}
	fmt.Fprintf(env.Stderr, "wrote a baseline of %d finding(s) to %s\n", len(b.Entries), f.writeBaseline)
	return nil
}

// prefixRelTo returns the path of root below relTo, as a slash path ("" when
// they are the same directory).
func prefixRelTo(root, relTo string) (string, error) {
	r, err := realDir(root)
	if err != nil {
		return "", fmt.Errorf("%s does not exist", root)
	}
	b, err := realDir(relTo)
	if err != nil {
		return "", fmt.Errorf("--rel-to %s does not exist", relTo)
	}
	rel, err := utils.RelSlash(b, r)
	if err != nil {
		return "", fmt.Errorf("%s is not inside --rel-to %s", root, relTo)
	}
	if rel == "." {
		return "", nil
	}
	return rel, nil
}

func realDir(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func writeScanText(w io.Writer, res *scan.Result, showSuppressed bool) error {
	return writeScanTextView(w, res, showSuppressed, "all")
}

func writeScanTextView(w io.Writer, res *scan.Result, showSuppressed bool, view string) error {
	return writeScanTextViewTrace(w, res, showSuppressed, view, false)
}

func writeScanTextViewTrace(w io.Writer, res *scan.Result, showSuppressed bool, view string, showTrace bool) error {
	return writeScanTextViewOptions(w, res, showSuppressed, view, showTrace, false)
}

// weakMentionsLast keeps the document order but moves name mentions found in a
// weak position (a macro, a test name, a sentence in a string) behind the rest,
// so the first background rows are the ones that look like use.
func weakMentionsLast(fs []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, len(fs))
	copy(out, fs)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].TriageReason != "mention-weak-position" && out[j].TriageReason == "mention-weak-position"
	})
	return out
}

func writeScanTextViewOptions(w io.Writer, res *scan.Result, showSuppressed bool, view string, showTrace, showCoverage bool) error {
	var displayed []finding.Finding
	for _, f := range res.Document.Findings {
		triage := f.Triage
		if triage == "" {
			triage = finding.TriageReview
		}
		if view == "all" || view == triage {
			displayed = append(displayed, f)
		}
	}
	for _, section := range []struct{ name, triage string }{{"REVIEW", finding.TriageReview}, {"BACKGROUND INVENTORY", finding.TriageBackground}} {
		if view != "all" && view != section.triage {
			continue
		}
		fmt.Fprintln(w, section.name)
		tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
		header := "LOCATION\tSTATUS\tFINDING\tROLE\tEVIDENCE\tCONFIDENCE\tFLAGS\tCONTEXT\tRULE"
		if showSuppressed {
			header += "\tSUPPRESSED"
		}
		fmt.Fprintln(tw, header)
		for _, f := range weakMentionsLast(res.Document.Findings) {
			if f.Triage != section.triage && !(f.Triage == "" && section.triage == finding.TriageReview) {
				continue
			}
			if f.Suppressed != nil && !showSuppressed {
				continue
			}
			loc := fmt.Sprintf("%s:%d", f.File, f.Line)
			if f.Col > 0 {
				loc = fmt.Sprintf("%s:%d:%d", f.File, f.Line, f.Col)
			}
			line := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s", loc, f.Status, describeFinding(f), dash(f.Role),
				dash(f.Evidence), dash(f.Confidence), dash(strings.Join(f.Flags, ",")), dash(f.Context), f.Rule)
			if showSuppressed {
				sup := "-"
				if f.Suppressed != nil {
					sup = fmt.Sprintf("%s: %s", f.Suppressed.Kind, clipText(f.Suppressed.Reason, 60))
				}
				line += "\t" + sup
			}
			fmt.Fprintln(tw, line)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		if showTrace {
			for _, f := range weakMentionsLast(res.Document.Findings) {
				if f.Triage != section.triage && !(f.Triage == "" && section.triage == finding.TriageReview) {
					continue
				}
				if f.Suppressed != nil && !showSuppressed {
					continue
				}
				fmt.Fprintf(w, "TRACE %s %s:%d (%s)\n", f.ID, f.File, f.Line, f.TraceStatus)
				for _, step := range f.Trace {
					fmt.Fprintf(w, "  %s:%d %s %s\n", step.File, step.Line, step.Kind, step.Symbol)
				}
			}
		}
	}
	if view == "all" || view == "background" {
		for _, l := range res.Document.Leads {
			if l.Kind == finding.LeadUnmodeledCall {
				continue
			}
			fmt.Fprintf(w, "dependency lead: %s:%d %s\n", l.File, l.Line, l.Detail)
		}
	}
	if len(res.Document.Coverage) > 0 {
		counts := map[string]int{}
		for _, gap := range res.Document.Coverage {
			counts[gap.Reason]++
		}
		var reasons []string
		for reason := range counts {
			reasons = append(reasons, reason)
		}
		sort.Strings(reasons)
		var summary []string
		for _, reason := range reasons {
			summary = append(summary, fmt.Sprintf("%s %d", reason, counts[reason]))
		}
		fmt.Fprintf(w, "COVERAGE GAPS (%d files): %s\n", len(res.Document.Coverage), strings.Join(summary, ", "))
		if showCoverage {
			for _, gap := range res.Document.Coverage {
				fmt.Fprintf(w, "  %s (%s): %s\n", gap.File, gap.Language, gap.Reason)
			}
		}
	}
	writeVerified(w, displayed)
	writeAdvice(w, displayed)
	fmt.Fprintln(w)
	writeScanStats(w, res.Stats)
	return nil
}

// writeAdvice lists what to do, most urgent first. Findings with the same
// answer share one entry.
func writeAdvice(w io.Writer, fs []finding.Finding) {
	type entry struct {
		severity, what string
		at             []string
	}
	byKey := map[string]*entry{}
	var order []*entry
	for _, f := range fs {
		advice := export.Brief(f)
		if f.Suppressed != nil || len(advice) == 0 {
			continue
		}
		what := export.Describe(f) + " (" + f.Role + ")\n    " + strings.Join(advice, "\n    ")
		e := byKey[what]
		if e == nil {
			e = &entry{severity: f.Severity, what: what}
			byKey[what] = e
			order = append(order, e)
		}
		e.at = append(e.at, fmt.Sprintf("%s:%d", f.File, f.Line))
	}
	if len(order) == 0 {
		return
	}
	sort.SliceStable(order, func(i, j int) bool { return advise.Rank(order[i].severity) < advise.Rank(order[j].severity) })
	fmt.Fprintln(w, "\nADVICE")
	for _, e := range order {
		at := e.at
		more := ""
		if len(at) > 3 {
			at, more = at[:3], fmt.Sprintf(" and %d more", len(at)-3)
		}
		fmt.Fprintf(w, "[%s] %s\n    at %s%s\n", e.severity, e.what, strings.Join(at, ", "), more)
	}
}

// describeFinding is the one-cell description of a finding.
func describeFinding(f finding.Finding) string {
	if f.Purpose == finding.PurposeUnknown {
		f.Purpose = ""
		return describeFinding(f) + " (purpose unknown)"
	}
	if f.IsSignal() && f.Algorithm == "" && f.Status == finding.StatusResolved {
		return "signal: " + clipText(f.Detail, 120)
	}
	switch f.Status {
	case finding.StatusUnknown:
		return "unknown: " + clipText(f.Detail, 100)
	case finding.StatusAmbiguous:
		var c []string
		for _, x := range f.Candidates {
			c = append(c, describeParts(x.Algorithm, x.Mode, x.KeyBits, x.Curve, x.Hash, ""))
		}
		return "one of: " + strings.Join(c, " | ")
	}
	s := describeParts(f.Algorithm, f.Mode, f.KeyBits, f.Curve, f.Hash, f.Padding)
	if f.Iterations > 0 {
		s += fmt.Sprintf(" iterations=%d", f.Iterations)
	}
	return s
}

func describeParts(alg, mode string, bits int, curve, hash, padding string) string {
	s := alg
	if mode != "" {
		s += " mode=" + mode
	}
	if bits > 0 {
		s += fmt.Sprintf(" bits=%d", bits)
	}
	if curve != "" {
		s += " curve=" + curve
	}
	if hash != "" {
		s += " hash=" + hash
	}
	if padding != "" {
		s += " padding=" + padding
	}
	return s
}

func clipText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

func writeScanStats(w io.Writer, st scan.Stats) {
	fmt.Fprintf(w, "files: %d seen, %d read; skipped: %s\n", st.FilesSeen, st.FilesRead, countList(st.Skipped))
	if len(st.NoReader) > 0 {
		fmt.Fprintf(w, "no reader for: %s\n", countList(st.NoReader))
	}
	fmt.Fprintf(w, "observations: %d", st.Observations)
	if st.InvalidObservations > 0 {
		fmt.Fprintf(w, " (%d invalid dropped)", st.InvalidObservations)
	}
	fmt.Fprintf(w, "\nfindings: %d total; resolved %d, ambiguous %d, unknown %d\n", st.Total,
		st.Findings[finding.StatusResolved], st.Findings[finding.StatusAmbiguous], st.Findings[finding.StatusUnknown])
	if n := suppressedTotal(st); n > 0 {
		fmt.Fprintf(w, "suppressed: %d of the findings (%s); they stay in the JSON report and are not counted by --fail-on (--show-suppressed lists them)\n", n, countList(st.Suppressed))
	}
	if st.Policy != "" {
		fmt.Fprintf(w, "policy: %s\n", st.Policy)
	}
	if r := st.Resolve; r != nil && (r.Wrappers > 0 || r.WrapperCalls > 0 || r.ConstantsResolved > 0 || r.ConfigLookups > 0 || r.AmbiguousCalls > 0) {
		fmt.Fprintf(w, "resolve: %d wrapper(s) found (%d with call sites), %d call(s) read through a wrapper, %d ambiguous call(s), %d constant(s) of other files, %d config lookup(s) over %d config file(s)\n",
			r.Wrappers, r.FoldedWrappers, r.WrapperCalls, r.AmbiguousCalls, r.ConstantsResolved, r.ConfigLookups, r.ConfigFiles)
	}
	if st.Signals > 0 {
		fmt.Fprintf(w, "signals: %d of the findings are candidates for missing protection or insecure configuration (--no-signals hides them)\n", st.Signals)
	}
	if st.Unmodeled > 0 {
		fmt.Fprintf(w, "unmodeled: %d call(s) in known crypto namespaces (listed as leads in JSON)\n", st.Unmodeled)
	}
}

func countList(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, m[k])
	}
	return strings.Join(parts, " ")
}

func suppressedTotal(st scan.Stats) int {
	n := 0
	for _, c := range st.Suppressed {
		n += c
	}
	return n
}

func outsideLink(root, path string) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		return false
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return true
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return true
	}
	_, err = utils.RelSlash(realRoot, target)
	return err != nil
}

func createRegular(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to write through symlink %s", path)
	}
	return os.Create(path)
}
