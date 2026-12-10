package scan

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"encrypinv/internal/core/constructs"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/c"
	"encrypinv/internal/core/readers/config"
	"encrypinv/internal/core/readers/cpp"
	"encrypinv/internal/core/readers/csharp"
	"encrypinv/internal/core/readers/golang"
	"encrypinv/internal/core/readers/java"
	"encrypinv/internal/core/readers/js"
	"encrypinv/internal/core/readers/manifest"
	"encrypinv/internal/core/readers/pem"
	"encrypinv/internal/core/readers/python"
	"encrypinv/internal/core/readers/rust"
	"encrypinv/internal/core/readers/shell"
	"encrypinv/internal/core/readers/ts"
	"encrypinv/internal/core/resolve"
	"encrypinv/internal/core/signals"
	"encrypinv/internal/core/suppress"
	"encrypinv/internal/core/walk"
	"encrypinv/internal/utils"
)

// Skip reasons that the walk does not know.
const (
	SkipNoReader     = "no-reader"     // the file's language has no reader
	SkipUnclassified = "unclassified"  // the walk could not tell the language
	SkipReaderError  = "reader-error"  // the reader failed on the file
	SkipReadError    = "unreadable"    // the file could not be read (same word as the walk's)
	SkipConfigIgnore = "config-ignore" // the file matches an ignore pattern of .encryp.yml
)

// DefaultReaders returns the source, config, manifest and PEM readers.
func DefaultReaders() observe.Readers {
	return observe.Readers{
		golang.Lang:  golang.New(),
		"python":     python.New(),
		"java":       java.Reader{},
		"c":          c.New(),
		"cpp":        cpp.New(),
		"javascript": js.New(),
		"typescript": ts.New(),
		"rust":       rust.New(),
		"csharp":     csharp.New(),
		"config":     config.New(),
		shell.Lang:   shell.New(),
		"manifest":   manifest.New(),
		"pem":        pem.New(),
	}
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
	if maxSize < 0 {
		maxSize = 1 << 40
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
				sums[i] = resolve.Summarize(f.RelPath, readerLang(f), l.obs, index)
			}
		})
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ropts := resolve.RepoOptions{Sinks: index}
		if opts.Config != nil {
			ropts.Declared = opts.Config.DeclaredWrappers()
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
		r.findings = append(r.findings, engine.MatchFile(matchObs, f.Context)...)
		r.findings = append(r.findings, index.handWritten(detector.Find(l.content, l.lang), f.RelPath, f.Context)...)
		if !sigEngine.Empty() {
			// A signal that defers to the algorithm findings is dropped on a line
			// where one of them already reports the use.
			lines := map[int]bool{}
			for _, af := range r.findings {
				lines[af.Line] = true
			}
			r.findings = append(r.findings, sigEngine.MatchFile(valid, f.Context, func(line int) bool { return lines[line] })...)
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
	for _, r := range results {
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
		all = append(all, r.findings...)
	}
	if len(st.NoReader) == 0 {
		st.NoReader = nil
	}
	prefix := cleanPrefix(opts.PathPrefix)
	if prefix != "" {
		for i := range all {
			all[i].File = path.Join(prefix, all[i].File)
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
		Document: finding.Document{Schema: finding.SchemaVersion, Findings: all},
		Stats:    st, Warnings: warnings,
	}, nil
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

// FailOn counts the findings that meet a threshold. weak: resolved findings
// flagged weak or deprecated; quantum: those plus findings flagged
// quantum-vulnerable. The flags come from the facts of the matched entities and
// from the policy verdicts that advise.Apply adds. Findings in test
// or vendored code do not count. Ambiguous and unknown findings never count:
// the tool does not know what they are. Suppressed findings do not count
// either: they stay in the report, with their reason.
func FailOn(fs []finding.Finding, threshold string) int {
	if threshold != FailWeak && threshold != FailQuantum {
		return 0
	}
	n := 0
	for _, f := range fs {
		if f.Status != finding.StatusResolved || f.Context == "test" || f.Context == "vendored" || f.Suppressed != nil {
			continue
		}
		hit := false
		for _, fl := range f.Flags {
			switch fl {
			case "weak", "deprecated":
				hit = true
			case "quantum-vulnerable":
				hit = hit || threshold == FailQuantum
			}
		}
		if hit {
			n++
		}
	}
	return n
}
