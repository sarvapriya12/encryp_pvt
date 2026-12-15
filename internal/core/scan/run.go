package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"encrypinv/internal/core/constructs"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readerdata"
	"encrypinv/internal/core/readers/batch"
	"encrypinv/internal/core/readers/c"
	"encrypinv/internal/core/readers/component"
	"encrypinv/internal/core/readers/config"
	"encrypinv/internal/core/readers/cpp"
	"encrypinv/internal/core/readers/csharp"
	"encrypinv/internal/core/readers/golang"
	"encrypinv/internal/core/readers/java"
	"encrypinv/internal/core/readers/js"
	"encrypinv/internal/core/readers/jvmlike"
	"encrypinv/internal/core/readers/lexical"
	"encrypinv/internal/core/readers/manifest"
	"encrypinv/internal/core/readers/pem"
	"encrypinv/internal/core/readers/php"
	"encrypinv/internal/core/readers/python"
	"encrypinv/internal/core/readers/ruby"
	"encrypinv/internal/core/readers/rust"
	"encrypinv/internal/core/readers/shell"
	"encrypinv/internal/core/readers/ts"
	"encrypinv/internal/core/resolve"
	"encrypinv/internal/core/signals"
	"encrypinv/internal/core/suppress"
	"encrypinv/internal/core/trace"
	"encrypinv/internal/core/walk"
	"encrypinv/internal/utils"
)

// Skip reasons that the walk does not know.
const (
	SkipAsset         = "asset"                 // an image, font or media file; not a gap
	SkipNoReader      = "no-reader"             // the file's language has no reader
	SkipUnclassified  = "unclassified"          // the walk could not tell the language
	SkipReaderError   = "reader-error"          // the reader failed on the file
	SkipReadError     = "unreadable"            // the file could not be read (same word as the walk's)
	SkipConfigIgnore  = "config-ignore"         // the file matches an ignore pattern of .encryp.yml
	SkipPartialReader = "invalid-observation"   // reader returned observations that failed validation
	SkipEmbeddedOnly  = "embedded-script-only"  // template expressions and inline handlers are not parsed
	SkipTemplateOnly  = "template-syntax-only"  // source reader did not interpret template directives
	SkipLexicalOnly   = "lexical-calls-only"    // no full syntax reader for the language
	SkipTokenReader   = "token-reader"          // token-based reader without full syntax resolution
	SkipHCLLimited    = "hcl-structure-limited" // block headers are read, but HCL expressions and nested values are not fully resolved
)

// DefaultReaders returns the source, config, manifest and PEM readers.
// configurable is implemented by a reader that takes the lists and rules it
// needs (names of hashes, ciphers and protocols) from the knowledge base
// instead of holding them in code.
type configurable interface {
	WithData(readerdata.Data) observe.Reader
}

func DefaultReaders() observe.Readers {
	r := observe.Readers{
		golang.Lang:  golang.New(),
		"python":     python.New(),
		"java":       java.Reader{},
		"kotlin":     jvmlike.New(),
		"scala":      jvmlike.New(),
		"groovy":     jvmlike.New(),
		"c":          c.New(),
		"cpp":        cpp.New(),
		"javascript": js.New(),
		"typescript": ts.New(),
		"component":  component.New(),
		"html":       component.New(),
		"batch":      batch.New(),
		"rust":       rust.New(),
		"csharp":     csharp.New(),
		"php":        php.New(),
		"ruby":       ruby.New(),
		"config":     config.New(),
		shell.Lang:   shell.New(),
		"manifest":   manifest.New(),
		"pem":        pem.New(),
	}
	for _, lang := range walk.SourceLanguages() {
		if r[lang] == nil {
			r[lang] = lexical.New()
		}
	}
	return r
}

// readerLang selects the syntax reader from the walker's file kind. Manifest
// and config files have many syntax names (JSON, TOML, nginx, requirements),
// while the observation and binding vocabularies use one name for each kind.
func readerLang(f walk.File) string {
	switch f.Kind {
	case walk.KindManifest:
		return "manifest"
	case walk.KindConfig:
		return "config"
	case walk.KindKey:
		if f.Lang == "pem" || f.Lang == "der" {
			return "pem"
		}
	}
	return f.Lang
}

// fileResult is what one file contributed.
type fileResult struct {
	findings []finding.Finding
	leads    []finding.Lead
	obs      int
	invalid  int
	read     bool
	skip     string
	noReader string
	warning  string
}

// forEach runs fn for every index below n on a pool of workers and returns
// when all are done or the context is cancelled.
func forEach(ctx context.Context, n, workers int, fn func(i int)) {
	if workers > n {
		workers = n
	}
	if workers < 1 {
		workers = 1
	}
	idx := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range idx {
				fn(i)
			}
		}()
	}
feed:
	for i := 0; i < n; i++ {
		select {
		case idx <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(idx)
	wg.Wait()
}

// Run scans the repository at root: it walks it, reads each file with the
// reader of its language, matches the observations against the bindings of kb
// and returns the findings in canonical order with fingerprints assigned. The
// result does not depend on the number of workers.
//
// Unless Options.NoResolve is set, every file is read twice: the first pass
// builds the summaries the weakness package needs (definitions and wrappers,
// constants, call forms), the second pass rewrites each file's observations
// with them (wrapper calls, constants of other files, config lookup) and
// matches the result.
func Run(ctx context.Context, root string, kb *knowledge.KB, rd observe.Reader, opts Options) (*Result, error) {
	wo := opts.Walk
	if opts.Workers > 0 {
		wo.Workers = opts.Workers
	}
	wres, err := walk.Walk(ctx, root, wo)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	maxSize := wo.MaxFileSize
	if maxSize == 0 {
		maxSize = walk.DefaultMaxFileSize
	}
	if kb != nil {
		switch v := rd.(type) {
		case observe.Readers:
			if v != nil {
				rdata := kb.ReaderData()
				configured := make(observe.Readers, len(v))
				for lang, r := range v {
					if c, ok := r.(configurable); ok {
						r = c.WithData(rdata)
					}
					configured[lang] = r
				}
				rd = configured
			}
		case configurable:
			rd = v.WithData(kb.ReaderData())
		}
	}
	if opts.Strict {
		rd = observe.Checked(rd)
	}
	var extra []knowledge.Binding
	if opts.Config != nil {
		extra = opts.Config.KnowledgeBindings()
		if len(opts.Config.Ignore) > 0 {
			m := walk.NewMatcher()
			m.Add("", []byte(strings.Join(opts.Config.Ignore, "\n")+"\n"))
			for i := range wres.Files {
				if wres.Files[i].SkipReason == "" && m.Ignored(wres.Files[i].RelPath, false) {
					wres.Files[i].SkipReason = SkipConfigIgnore
				}
			}
		}
	}
	index := NewIndexWith(kb, extra)
	engine := NewEngine(index, MatchOptions{Composite: opts.Composite, Mentions: opts.Mentions, Libraries: opts.Libraries})
	var sigEngine *signals.Engine
	if !opts.NoSignals {
		sigEngine, err = signals.New(kb)
		if err != nil {
			return nil, fmt.Errorf("scan: signals: %w", err)
		}
	}
	detector, err := constructs.New(kb.Constructions())
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	known, hasTable := rd.(observe.Readers)

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers > 8 {
			workers = 8
		}
	}
	// load reads and reads-through one file: the observations (valid ones,
	// sorted), or the reason it was skipped.
	type loaded struct {
		obs      []observe.Observation
		content  []byte // code files only, for the hand-written fingerprints
		lang     string
		invalid  int
		read     bool
		skip     string
		noReader string
		warning  string
	}
	load := func(f walk.File) loaded {
		var l loaded
		if f.SkipReason != "" {
			l.skip = f.SkipReason
			return l
		}
		if f.Lang == "" || f.Lang == walk.LangUnknown {
			l.skip = SkipUnclassified
			return l
		}
		lang := readerLang(f)
		if hasTable {
			if x, ok := known[lang]; !ok || x == nil {
				l.skip, l.noReader = SkipNoReader, lang
				return l
			}
		}
		content, tooLarge, err := utils.ReadCapped(filepath.Join(abs, filepath.FromSlash(f.RelPath)), maxSize)
		if err != nil {
			var pe *os.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			l.skip, l.warning = SkipReadError, fmt.Sprintf("%s: cannot read: %v", f.RelPath, err)
			return l
		}
		if tooLarge {
			l.skip = walk.SkipTooLarge
			return l
		}
		obs, err := rd.Read(ctx, observe.File{Path: f.RelPath, Lang: lang, Content: content})
		if err != nil {
			if ctx.Err() != nil {
				return l
			}
			if errors.Is(err, observe.ErrNoReader) {
				l.skip, l.noReader = SkipNoReader, lang
				return l
			}
			l.skip, l.warning = SkipReaderError, fmt.Sprintf("%s: reader failed: %v", f.RelPath, err)
			return l
		}
		l.read = true
		// Embedded script observations use the TypeScript binding vocabulary.
		// The component reader itself retains its input language for strict
		// reader validation; the conversion happens only after it returns.
		if vocab := langpkg.Get(lang).ObsLang; vocab != "" {
			for i := range obs {
				obs[i].Lang = vocab
			}
		}
		if constructs.Reads(lang) {
			l.content, l.lang = content, lang
		}
		valid := obs[:0:0]
		for _, o := range obs {
			if o.Validate() != nil || o.File != f.RelPath {
				l.invalid++
				continue
			}
			valid = append(valid, o)
		}
		observe.Sort(valid)
		l.obs = valid
		return l
	}

	// first pass: summaries for the weakness package
	var repo *resolve.Repo
	if !opts.NoResolve {
		sums := make([]*resolve.FileSummary, len(wres.Files))
		forEach(ctx, len(wres.Files), workers, func(i int) {
			f := wres.Files[i]
			if f.SkipReason != "" || f.Lang == "" || f.Lang == walk.LangUnknown {
				return
			}
			if hasTable {
				if x, ok := known[readerLang(f)]; !ok || x == nil {
					return
				}
			}
			if l := load(f); l.read {
				lang := readerLang(f)
				if vocab := langpkg.Get(lang).ObsLang; vocab != "" {
					lang = vocab
				}
				sums[i] = resolve.Summarize(f.RelPath, lang, l.obs, index)
			}
		})
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ropts := resolve.RepoOptions{Sinks: index}
		if opts.Config != nil {
			ropts.Declared = opts.Config.DeclaredWrappers()
		}
		goMods := map[string]string{}
		for _, f := range wres.Files {
			if f.SkipReason != "" || path.Base(f.RelPath) != "go.mod" {
				continue
			}
			content, tooLarge, err := utils.ReadCapped(filepath.Join(abs, filepath.FromSlash(f.RelPath)), maxSize)
			if err != nil || tooLarge {
				continue
			}
			if mod := parseGoModule(content); mod != "" {
				dir := path.Dir(f.RelPath)
				if dir == "." {
					dir = ""
				}
				goMods[dir] = mod
			}
		}
		if len(goMods) > 0 {
			ropts.GoModules = goMods
		}
		ropts.Config = func() resolve.ConfigSource {
			var files []resolve.ConfigFile
			for _, f := range wres.Files {
				if f.SkipReason != "" || !resolve.IsConfigName(f.RelPath) {
					continue
				}
				content, tooLarge, err := utils.ReadCapped(filepath.Join(abs, filepath.FromSlash(f.RelPath)), maxSize)
				if err != nil || tooLarge {
					continue
				}
				files = append(files, resolve.ConfigFile{Path: f.RelPath, Content: content})
			}
			return resolve.NewConfigIndex(files)
		}
		repo = resolve.NewRepo(sums, ropts)
	}

	// second pass: rewrite, match
	results := make([]fileResult, len(wres.Files))
	forEach(ctx, len(wres.Files), workers, func(i int) {
		f := wres.Files[i]
		r := &results[i]
		l := load(f)
		r.skip, r.noReader, r.warning, r.invalid, r.read = l.skip, l.noReader, l.warning, l.invalid, l.read
		if !l.read {
			return
		}
		valid := l.obs
		r.obs = len(valid)
		matchObs := valid
		if repo != nil {
			var notes []resolve.Note
			matchObs, notes = repo.Rewrite(valid)
			for _, n := range notes {
				r.findings = append(r.findings, finding.Finding{
					Rule: n.Rule, File: n.File, Line: n.Line, Col: n.Col, Function: n.Function,
					Evidence: "called", Context: contextOf(f.Context), Status: finding.StatusUnknown, Confidence: "low",
					Detail: n.Detail,
				})
			}
		}
		fileFindings, fileLeads := engine.MatchAndLeadsFile(matchObs, f.Context)
		r.findings = append(r.findings, fileFindings...)
		r.leads = append(r.leads, fileLeads...)
		// cmd's RANDOM expansion is a random-number operation even though the
		// platform does not document a stable generator algorithm. Keep it unknown.
		for _, o := range valid {
			if o.Lang == "batch" && o.Kind == observe.KindCall && o.Symbol == "cmd.RANDOM" {
				r.findings = append(r.findings, finding.Finding{Rule: "batch-random-expansion", File: o.File, Line: o.Line, Col: o.Col, Function: o.Function, Role: "rng", Evidence: "called", Context: contextOf(f.Context), Status: finding.StatusUnknown, Confidence: "high", Detail: "cmd RANDOM variable expansion; generator algorithm and output purpose are unknown"})
			}
		}
		r.findings = append(r.findings, index.handWritten(detector.Find(l.content, l.lang), f.RelPath, f.Context)...)
		if !sigEngine.Empty() {
			// A signal that defers to the algorithm findings is dropped on a line
			// where one of them already reports the use.
			lines := map[int]bool{}
			for _, af := range r.findings {
				lines[af.Line] = true
			}
			var envLookup signals.EnvLookup
			if repo != nil {
				if res := repo.EnvResolver(valid); res != nil {
					envLookup = res
				}
			}
			r.findings = append(r.findings, sigEngine.MatchFileWithEnv(valid, f.Context, func(line int) bool { return lines[line] }, envLookup)...)
		}
		destinations := securityDestinations(valid)
		securityCallers := securityCallChain(valid)
		for j := range r.findings {
			if r.findings[j].Rule != RuleLibraryImported {
				classifyFinding(&r.findings[j], destinations[r.findings[j].Line], securityCallers[r.findings[j].Function], f.Kind == walk.KindConfig)
			}
		}
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	st := Stats{
		WalkSource: wres.Stats.Source, FilesSeen: len(wres.Files),
		Skipped: map[string]int{}, NoReader: map[string]int{}, Findings: map[string]int{},
	}
	warnings := append([]string{}, wres.Warnings...)
	var all []finding.Finding
	var leads []finding.Lead
	var gaps []finding.CoverageGap
	coverageFiles := make([]finding.CoverageFile, 0, len(results))
	for i, r := range results {
		status := "read"
		reason := r.skip
		if !r.read {
			status = "skipped"
		} else if r.invalid > 0 {
			status, reason = "partial", SkipPartialReader
		} else if cov := langpkg.Get(wres.Files[i].Lang).Coverage; cov == SkipEmbeddedOnly {
			status, reason = "partial", SkipEmbeddedOnly
		} else if cov == SkipHCLLimited {
			status, reason = "partial", SkipHCLLimited
		} else if walk.TemplateSource(wres.Files[i].RelPath) {
			status, reason = "partial", SkipTemplateOnly
		} else if langpkg.Get(readerLang(wres.Files[i])).Coverage == "token-reader" {
			status, reason = "partial", SkipTokenReader
		} else if readers, ok := rd.(observe.Readers); ok {
			if _, lexicalOnly := readers[readerLang(wres.Files[i])].(lexical.Reader); lexicalOnly {
				status, reason = "partial", SkipLexicalOnly
			}
		}
		coverageFiles = append(coverageFiles, finding.CoverageFile{File: wres.Files[i].RelPath, Language: wres.Files[i].Lang, Kind: wres.Files[i].Kind, Status: status, Reason: reason, Observations: r.obs, InvalidObservations: r.invalid})
		if r.read {
			st.FilesRead++
		}
		if r.skip != "" {
			st.Skipped[r.skip]++
		}
		if r.noReader != "" {
			st.NoReader[r.noReader]++
		}
		if r.warning != "" {
			warnings = append(warnings, r.warning)
		}
		st.Observations += r.obs
		st.InvalidObservations += r.invalid
		if wres.Files[i].Kind == walk.KindAsset {
			if !r.read {
				coverageFiles[len(coverageFiles)-1].Reason = SkipAsset
			}
		} else if reason != "" {
			gaps = append(gaps, finding.CoverageGap{File: wres.Files[i].RelPath, Language: wres.Files[i].Lang, Reason: reason})
		}
		for _, f := range r.findings {
			if f.Rule == RuleLibraryImported || f.Rule == "mention.dependency" {
				leads = append(leads, finding.Lead{File: f.File, Line: f.Line, Kind: finding.LeadLibraryImport, Detail: f.Detail, Algorithm: f.Algorithm})
				continue
			}
			all = append(all, f)
		}
		for _, l := range r.leads {
			if l.Kind == finding.LeadUnmodeledCall {
				if l.Count > 0 {
					st.Unmodeled += l.Count
				} else {
					st.Unmodeled++
				}
			}
			leads = append(leads, l)
		}
	}
	if len(st.NoReader) == 0 {
		st.NoReader = nil
	}
	prefix := cleanPrefix(opts.PathPrefix)
	if prefix != "" {
		for i := range all {
			all[i].File = path.Join(prefix, all[i].File)
			for j := range all[i].Trace {
				all[i].Trace[j].File = path.Join(prefix, all[i].Trace[j].File)
			}
		}
		for i := range leads {
			leads[i].File = path.Join(prefix, leads[i].File)
		}
		for i := range gaps {
			gaps[i].File = path.Join(prefix, gaps[i].File)
		}
		for i := range coverageFiles {
			coverageFiles[i].File = path.Join(prefix, coverageFiles[i].File)
		}
	}
	for i := range all {
		if len(all[i].Trace) == 0 {
			all[i].Trace = []trace.Step{{File: all[i].File, Line: all[i].Line, Kind: "reported-use", Symbol: all[i].Rule}}
		}
		all[i].TraceStatus = "supporting"
		if len(all[i].Trace) == 1 {
			all[i].TraceStatus = "anchor-only"
		}
		if all[i].Status == finding.StatusAmbiguous {
			all[i].TraceStatus = "representative"
		}
		for _, step := range all[i].Trace {
			if step.Kind == "truncated" {
				all[i].TraceStatus = "truncated"
				break
			}
		}
	}
	finding.Finalize(all)
	if repo != nil {
		rs := repo.Stats()
		st.Resolve = &rs
	}
	if opts.Config != nil && opts.Config.Policy != "" {
		st.Policy = opts.Config.Policy
	}
	if opts.Suppress.Active() {
		src := opts.Suppress.Sources
		src.Lines = func(file string) ([]string, bool) {
			content, tooLarge, err := utils.ReadCapped(filepath.Join(abs, filepath.FromSlash(file)), maxSize)
			if err != nil || tooLarge {
				return nil, false
			}
			text := strings.TrimPrefix(string(content), "\xef\xbb\xbf")
			return strings.Split(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n"), true
		}
		strip := func(p string) string {
			if prefix != "" {
				return strings.TrimPrefix(p, prefix+"/")
			}
			return p
		}
		ss, w := suppress.Apply(all, src, strip)
		warnings = append(warnings, w...)
		st.Suppressed = ss.ByKind
		st.UnusedSuppressions = ss.Unused
	}
	for _, f := range all {
		st.Findings[f.Status]++
		if f.IsSignal() {
			st.Signals++
		}
	}
	st.Total = len(all)
	if all == nil {
		all = []finding.Finding{}
	}
	sort.Strings(warnings)
	return &Result{
		Document: finding.Document{Schema: finding.SchemaVersion, Findings: all, Leads: leads, Coverage: gaps, CoverageFiles: coverageFiles},
		Stats:    st, Warnings: warnings,
	}, nil
}

func parseGoModule(content []byte) string {
	s := strings.TrimPrefix(string(content), "\xef\xbb\xbf")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			mod := fields[1]
			if strings.HasPrefix(mod, "\"") || strings.HasPrefix(mod, "`") {
				if u, err := strconv.Unquote(mod); err == nil {
					mod = u
				}
			}
			return mod
		}
	}
	return ""
}

// cleanPrefix normalises a path prefix to a clean slash path without leading
// or trailing slashes ("" for none).
func cleanPrefix(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = path.Clean("/" + p)
	return strings.Trim(p, "/")
}

// ValidPrefix reports whether p is usable as Options.PathPrefix: a relative
// path with no .. element.
func ValidPrefix(p string) bool {
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':') {
		return false
	}
	for _, e := range strings.Split(p, "/") {
		if e == ".." {
			return false
		}
	}
	return true
}

// Fail-on thresholds.
const (
	FailNone    = "none"
	FailWeak    = "weak"
	FailQuantum = "quantum"
)

// FailOn counts the findings that meet a threshold. weak: findings flagged
// weak or deprecated; quantum: those plus findings flagged quantum-vulnerable.
// The flags come from the facts of the matched entities and from the policy
// verdicts that advise.Apply adds. An ambiguous finding carries a flag only
// when every candidate has it. An allowlist counts by what it permits:
// possible-weak like weak, possible-quantum-vulnerable like quantum-vulnerable.
// Other unknown findings, findings in test or vendored code, in the background
// or suppressed do not count.
func FailOn(fs []finding.Finding, threshold string) int {
	if threshold != FailWeak && threshold != FailQuantum {
		return 0
	}
	n := 0
	for _, f := range fs {
		// An allowlist says what is accepted, even when the choice made is unknown.
		allowlist := slices.Contains(f.Flags, "possible-weak") || slices.Contains(f.Flags, "possible-quantum-vulnerable")
		if (!allowlist && f.Status != finding.StatusResolved && f.Status != finding.StatusAmbiguous) || f.Context == "test" || f.Context == "vendored" || f.Triage == finding.TriageBackground || f.Suppressed != nil {
			continue
		}
		hit := false
		for _, fl := range f.Flags {
			switch fl {
			case "weak", "deprecated", "possible-weak":
				hit = true
			case "quantum-vulnerable", "possible-quantum-vulnerable":
				hit = hit || threshold == FailQuantum
			}
		}
		if hit {
			n++
		}
	}
	return n
}
