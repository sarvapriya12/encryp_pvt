package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"encrypinv/internal/core/constructs"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/resolve"
	"encrypinv/internal/core/signals"
	"encrypinv/internal/core/suppress"
	"encrypinv/internal/core/trace"
	"encrypinv/internal/core/walk"
	"encrypinv/internal/utils"
)

// pipeline holds what the steps of one Run share: the repository location, the
// readers, the match engines and the worker count. It is built once per Run
// and never changes afterwards, so its methods may run on several goroutines.
type pipeline struct {
	ctx       context.Context
	opts      Options
	abs       string
	maxSize   int64
	rd        observe.Reader
	known     observe.Readers
	hasTable  bool
	index     *Index
	engine    *Engine
	nameLayer *nameMatcher
	sig       *signals.Engine
	detector  *constructs.Detector
	workers   int
	steps     atomic.Int64 // files finished, over all passes
	stepMu    sync.Mutex   // makes the count and its report one action, so reports arrive in order
	total     int64
}

// loaded is what reading one file produced: its valid observations sorted, or
// the reason it was skipped.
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

// newPipeline walks the repository and prepares the readers and engines. The
// walk result is returned with the files the config ignore list removed marked
// as skipped.
func newPipeline(ctx context.Context, root string, kb *knowledge.KB, rd observe.Reader, opts Options) (*pipeline, *walk.Result, error) {
	wo := opts.Walk
	if opts.Workers > 0 {
		wo.Workers = opts.Workers
	}
	// Without git, a .gitignore rule may hide a config file that is committed.
	// Such files are consulted for the values code reads from them, and are
	// not scanned themselves.
	wo.KeepIgnored = resolve.IsSharedConfigName
	wres, err := walk.Walk(ctx, root, wo)
	if err != nil {
		return nil, nil, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, fmt.Errorf("scan: %w", err)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	maxSize := wo.MaxFileSize
	if maxSize == 0 {
		maxSize = walk.DefaultMaxFileSize
	}
	if kb != nil {
		rd = WithReaderData(rd, kb)
	}
	if opts.Strict {
		rd = observe.Checked(rd)
	}
	var extra []knowledge.Binding
	if opts.Config != nil {
		extra = opts.Config.KnowledgeBindings()
		ignoreFiles(wres, opts.Config.Ignore)
	}
	index := NewIndexWith(kb, extra)
	engine := NewEngine(index, MatchOptions{Composite: opts.Composite, Mentions: opts.Mentions, Libraries: opts.Libraries})
	var names *nameMatcher
	if opts.Mentions {
		names = newNameMatcher(kb)
	}
	var sigEngine *signals.Engine
	if !opts.NoSignals {
		sigEngine, err = signals.New(kb)
		if err != nil {
			return nil, nil, fmt.Errorf("scan: signals: %w", err)
		}
	}
	detector, err := constructs.New(kb.Constructions())
	if err != nil {
		return nil, nil, fmt.Errorf("scan: %w", err)
	}
	known, hasTable := rd.(observe.Readers)
	return &pipeline{
		ctx: ctx, opts: opts, abs: abs, maxSize: maxSize, rd: rd,
		known: known, hasTable: hasTable, index: index, engine: engine, nameLayer: names,
		sig: sigEngine, detector: detector, workers: workerCount(opts.Workers),
	}, wres, nil
}

// workerCount is the number of files read and matched at once.
func workerCount(requested int) int {
	if requested > 0 {
		return requested
	}
	n := runtime.GOMAXPROCS(0)
	if n > DefaultWorkerCap {
		n = DefaultWorkerCap
	}
	return n
}

// WithReaderData gives every reader that takes its name lists from the
// knowledge base the data of kb.
func WithReaderData(rd observe.Reader, kb *knowledge.KB) observe.Reader {
	rdata := kb.ReaderData()
	libraries := map[string][]string{}
	for _, binding := range kb.Bindings() {
		if binding.Library != "" {
			libraries[binding.Language] = append(libraries[binding.Language], binding.Library)
		}
	}
	configure := func(r observe.Reader) observe.Reader {
		if c, ok := r.(configurable); ok {
			r = c.WithData(rdata)
		}
		if c, ok := r.(interface {
			WithImportLibraries(map[string][]string) observe.Reader
		}); ok {
			r = c.WithImportLibraries(libraries)
		}
		return r
	}
	switch v := rd.(type) {
	case observe.Readers:
		if v == nil {
			return rd
		}
		configured := make(observe.Readers, len(v))
		for lang, r := range v {
			configured[lang] = configure(r)
		}
		return configured
	}
	return configure(rd)
}

// ignoreFiles marks the files that match an ignore pattern of .encryp.yml.
func ignoreFiles(wres *walk.Result, patterns []string) {
	if len(patterns) == 0 {
		return
	}
	m := walk.NewMatcher()
	m.Add("", []byte(strings.Join(patterns, "\n")+"\n"))
	for i := range wres.Files {
		if wres.Files[i].SkipReason == "" && m.Ignored(wres.Files[i].RelPath, false) {
			wres.Files[i].SkipReason = SkipConfigIgnore
		}
	}
}

// hasReader reports whether the reader table has a reader for the file. Without
// a table (a single reader) every file has one.
func (p *pipeline) hasReader(f walk.File) bool {
	if !p.hasTable {
		return true
	}
	x, ok := p.known[readerLang(f)]
	return ok && x != nil
}

// load reads and reads-through one file: the observations (valid ones,
// sorted), or the reason it was skipped.
func (p *pipeline) load(f walk.File) loaded {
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
	if !p.hasReader(f) {
		l.skip, l.noReader = SkipNoReader, lang
		return l
	}
	content, tooLarge, err := utils.ReadCapped(filepath.Join(p.abs, filepath.FromSlash(f.RelPath)), p.maxSize)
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
	obs, err := p.rd.Read(p.ctx, observe.File{Path: f.RelPath, Lang: lang, Content: content})
	if err != nil {
		if p.ctx.Err() != nil {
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
	// Readers retain source language for strict validation. Only observations
	// proven safe by the lexical import grammar take its reused vocabulary.
	vocab := langpkg.Get(lang).ObsLang
	for i := range obs {
		if vocab != "" {
			obs[i].Lang = vocab
		}
		if obs[i].BindingLang != "" {
			obs[i].Lang = obs[i].BindingLang
			obs[i].BindingLang = ""
		}
	}
	if constructs.Reads(lang) || p.nameLayer != nil {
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

// summaries is the first pass: one summary per readable file, for the
// weakness package. A file that cannot be read has a nil summary.
func (p *pipeline) summaries(files []walk.File) []*resolve.FileSummary {
	sums := make([]*resolve.FileSummary, len(files))
	p.total = int64(len(files)) * p.passes()
	forEach(p.ctx, len(files), p.workers, func(i int) {
		defer p.step()
		f := files[i]
		if f.SkipReason != "" || f.Lang == "" || f.Lang == walk.LangUnknown {
			return
		}
		if !p.hasReader(f) {
			return
		}
		if l := p.load(f); l.read {
			lang := readerLang(f)
			vocab := langpkg.Get(lang).ObsLang
			if vocab == "" {
				vocab = langpkg.Get(lang).Calls.BindingLang
			}
			if vocab != "" {
				lang = vocab
			}
			sums[i] = resolve.Summarize(f.RelPath, lang, l.obs, p.index)
		}
	})
	return sums
}

// buildRepo joins the summaries into the repository view: wrappers, constants,
// Go module paths and the config files that settings are looked up in.
func (p *pipeline) buildRepo(files []walk.File, ignoredConfig []string, sums []*resolve.FileSummary) *resolve.Repo {
	ropts := resolve.RepoOptions{Sinks: p.index}
	if p.opts.Config != nil {
		ropts.Declared = p.opts.Config.DeclaredWrappers()
	}
	if goMods := p.goModules(files); len(goMods) > 0 {
		ropts.GoModules = goMods
	}
	ropts.Config = func() resolve.ConfigSource {
		var paths []string
		for _, f := range files {
			if f.SkipReason == "" && resolve.IsConfigName(f.RelPath) {
				paths = append(paths, f.RelPath)
			}
		}
		paths = append(paths, ignoredConfig...)
		var cfg []resolve.ConfigFile
		for _, rel := range paths {
			content, tooLarge, err := utils.ReadCapped(filepath.Join(p.abs, filepath.FromSlash(rel)), p.maxSize)
			if err != nil || tooLarge {
				continue
			}
			cfg = append(cfg, resolve.ConfigFile{Path: rel, Content: content})
		}
		return resolve.NewConfigIndex(cfg)
	}
	return resolve.NewRepo(sums, ropts)
}

// goModules maps each directory that holds a go.mod to its module path.
func (p *pipeline) goModules(files []walk.File) map[string]string {
	goMods := map[string]string{}
	for _, f := range files {
		if f.SkipReason != "" || path.Base(f.RelPath) != "go.mod" {
			continue
		}
		content, tooLarge, err := utils.ReadCapped(filepath.Join(p.abs, filepath.FromSlash(f.RelPath)), p.maxSize)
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
	return goMods
}

// matchFiles is the second pass: it rewrites and matches every file and
// returns one result per file, in the order of files.
func (p *pipeline) matchFiles(files []walk.File, repo *resolve.Repo) []fileResult {
	results := make([]fileResult, len(files))
	p.total = int64(len(files)) * p.passes()
	forEach(p.ctx, len(files), p.workers, func(i int) {
		defer p.step()
		p.matchFile(files[i], repo, &results[i])
	})
	return results
}

// matchFile reads one file and fills r with its findings and leads.
func (p *pipeline) matchFile(f walk.File, repo *resolve.Repo, r *fileResult) {
	l := p.load(f)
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
	fileFindings, fileLeads := p.engine.MatchAndLeadsFile(matchObs, f.Context)
	r.findings = append(r.findings, fileFindings...)
	r.leads = append(r.leads, fileLeads...)
	// cmd's RANDOM expansion is a random-number operation even though the
	// platform does not document a stable generator algorithm. Keep it unknown.
	for _, o := range valid {
		if o.Lang == "batch" && o.Kind == observe.KindCall && o.Symbol == "cmd.RANDOM" {
			r.findings = append(r.findings, finding.Finding{Rule: "batch-random-expansion", File: o.File, Line: o.Line, Col: o.Col, Function: o.Function, Role: "rng", Evidence: "called", Context: contextOf(f.Context), Status: finding.StatusUnknown, Confidence: "high", Detail: "cmd RANDOM variable expansion; generator algorithm and output purpose are unknown"})
		}
	}
	r.findings = append(r.findings, p.index.handWritten(p.detector.Find(l.content, l.lang), f.RelPath, f.Context)...)
	if !p.sig.Empty() {
		r.findings = append(r.findings, p.signalFindings(valid, f, repo, r.findings)...)
	}
	if p.nameLayer != nil && f.Kind == walk.KindSource && len(l.content) > 0 {
		more, capped := p.nameLayer.find(p.nameLayer.mask(l.content, l.lang), f.RelPath, f.Context, r.findings, p.index)
		r.findings = append(r.findings, more...)
		r.nameCapped = capped
	}
	destinations := securityDestinations(valid)
	securityCallers := securityCallChain(valid)
	for j := range r.findings {
		if r.findings[j].Rule != RuleLibraryImported {
			classifyFinding(&r.findings[j], destinations[r.findings[j].Line], securityCallers[r.findings[j].Function], f.Kind == walk.KindConfig)
		}
	}
}

// signalFindings returns the signals of one file. A signal that defers to the
// algorithm findings is dropped on a line where one of them already reports
// the use.
func (p *pipeline) signalFindings(valid []observe.Observation, f walk.File, repo *resolve.Repo, found []finding.Finding) []finding.Finding {
	lines := map[int]bool{}
	for _, af := range found {
		lines[af.Line] = true
	}
	var envLookup signals.EnvLookup
	if repo != nil {
		if res := repo.EnvResolver(valid); res != nil {
			envLookup = res
		}
	}
	return p.sig.MatchFileWithEnv(valid, f.Context, func(line int) bool { return lines[line] }, envLookup)
}

// collected is the per-file results joined into the lists of the document.
type collected struct {
	all      []finding.Finding
	leads    []finding.Lead
	gaps     []finding.CoverageGap
	coverage []finding.CoverageFile
	stats    Stats
	warnings []string
}

// coverageStatus tells how completely the file was read and why not.
func (p *pipeline) coverageStatus(f walk.File, r fileResult) (status, reason string) {
	status, reason = "read", r.skip
	if !r.read {
		return "skipped", reason
	}
	if r.invalid > 0 {
		return "partial", SkipPartialReader
	}
	cov := langpkg.Get(f.Lang).Coverage
	switch {
	case cov == SkipEmbeddedOnly:
		return "partial", SkipEmbeddedOnly
	case cov == SkipHCLLimited:
		return "partial", SkipHCLLimited
	case walk.TemplateSource(f.RelPath):
		return "partial", SkipTemplateOnly
	case langpkg.Get(readerLang(f)).Coverage == "token-reader":
		return "partial", SkipTokenReader
	}
	if readers, ok := p.rd.(observe.Readers); ok {
		if _, isLexical := readers[readerLang(f)].(lexicalOnly); isLexical {
			return "partial", SkipLexicalOnly
		}
	}
	return status, reason
}

// collect joins the results of all files, in file order.
func (p *pipeline) collect(wres *walk.Result, results []fileResult) collected {
	c := collected{
		stats: Stats{
			WalkSource: wres.Stats.Source, FilesSeen: len(wres.Files),
			Skipped: map[string]int{}, NoReader: map[string]int{}, Findings: map[string]int{},
		},
		warnings: append([]string{}, wres.Warnings...),
		coverage: make([]finding.CoverageFile, 0, len(results)),
	}
	st := &c.stats
	for i, r := range results {
		f := wres.Files[i]
		status, reason := p.coverageStatus(f, r)
		c.coverage = append(c.coverage, finding.CoverageFile{File: f.RelPath, Language: f.Lang, Kind: f.Kind, Status: status, Reason: reason, Observations: r.obs, InvalidObservations: r.invalid})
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
			c.warnings = append(c.warnings, r.warning)
		}
		st.Observations += r.obs
		st.InvalidObservations += r.invalid
		st.NameMentionsCapped += r.nameCapped
		if f.Kind == walk.KindAsset {
			if !r.read {
				c.coverage[len(c.coverage)-1].Reason = SkipAsset
			}
		} else if reason != "" {
			c.gaps = append(c.gaps, finding.CoverageGap{File: f.RelPath, Language: f.Lang, Reason: reason})
		}
		for _, fd := range r.findings {
			if fd.Rule == RuleLibraryImported || fd.Rule == "mention.dependency" {
				c.leads = append(c.leads, finding.Lead{File: fd.File, Line: fd.Line, Kind: finding.LeadLibraryImport, Detail: fd.Detail, Algorithm: fd.Algorithm})
				continue
			}
			c.all = append(c.all, fd)
		}
		for _, l := range r.leads {
			if l.Kind == finding.LeadUnmodeledCall {
				if l.Count > 0 {
					st.Unmodeled += l.Count
				} else {
					st.Unmodeled++
				}
			}
			c.leads = append(c.leads, l)
		}
	}
	if len(st.NoReader) == 0 {
		st.NoReader = nil
	}
	return c
}

// addPrefix puts the path prefix in front of every path of the collected
// lists, trace steps included.
func (c *collected) addPrefix(prefix string) {
	if prefix == "" {
		return
	}
	for i := range c.all {
		c.all[i].File = path.Join(prefix, c.all[i].File)
		for j := range c.all[i].Trace {
			c.all[i].Trace[j].File = path.Join(prefix, c.all[i].Trace[j].File)
		}
	}
	for i := range c.leads {
		c.leads[i].File = path.Join(prefix, c.leads[i].File)
	}
	for i := range c.gaps {
		c.gaps[i].File = path.Join(prefix, c.gaps[i].File)
	}
	for i := range c.coverage {
		c.coverage[i].File = path.Join(prefix, c.coverage[i].File)
	}
}

// setTraceStatus gives every finding a trace, and says how much of it is
// evidence.
func setTraceStatus(all []finding.Finding) {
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
}

// suppressFindings applies the inline and file suppressions and records what
// they did in the stats.
func (p *pipeline) suppressFindings(c *collected, prefix string) {
	if !p.opts.Suppress.Active() {
		return
	}
	src := p.opts.Suppress.Sources
	src.Lines = func(file string) ([]string, bool) {
		content, tooLarge, err := utils.ReadCapped(filepath.Join(p.abs, filepath.FromSlash(file)), p.maxSize)
		if err != nil || tooLarge {
			return nil, false
		}
		text := strings.TrimPrefix(string(content), "\xef\xbb\xbf")
		return strings.Split(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n"), true
	}
	strip := func(s string) string {
		if prefix != "" {
			return strings.TrimPrefix(s, prefix+"/")
		}
		return s
	}
	ss, w := suppress.Apply(c.all, src, strip)
	c.warnings = append(c.warnings, w...)
	c.stats.Suppressed = ss.ByKind
	c.stats.UnusedSuppressions = ss.Unused
}

// finish turns the per-file results into the result of the scan.
func (p *pipeline) finish(wres *walk.Result, results []fileResult, repo *resolve.Repo) *Result {
	c := p.collect(wres, results)
	prefix := cleanPrefix(p.opts.PathPrefix)
	c.addPrefix(prefix)
	c.all = anchorUnreadSinks(c.all)
	setTraceStatus(c.all)
	finding.Finalize(c.all)
	st := &c.stats
	if repo != nil {
		rs := repo.Stats()
		st.Resolve = &rs
	}
	if p.opts.Config != nil && p.opts.Config.Policy != "" {
		st.Policy = p.opts.Config.Policy
	}
	p.suppressFindings(&c, prefix)
	for _, f := range c.all {
		st.Findings[f.Status]++
		if f.IsSignal() {
			st.Signals++
		}
	}
	st.Total = len(c.all)
	if c.all == nil {
		c.all = []finding.Finding{}
	}
	sort.Strings(c.warnings)
	return &Result{
		Document: finding.Document{Schema: finding.SchemaVersion, Findings: c.all, Leads: c.leads, Coverage: c.gaps, CoverageFiles: c.coverage},
		Stats:    *st, Warnings: c.warnings,
	}
}

// passes is how many times every file is read.
func (p *pipeline) passes() int64 {
	if p.opts.NoResolve {
		return 1
	}
	return 2
}

// step reports one finished file to Options.Progress.
func (p *pipeline) step() {
	// Workers finish at the same moment. Counting and reporting under one lock keeps the reports in
	// order: "5 of 6" can never arrive after "6 of 6", so the progress bar always ends full.
	p.stepMu.Lock()
	defer p.stepMu.Unlock()
	n := p.steps.Add(1)
	if p.opts.Progress != nil {
		p.opts.Progress(int(n), int(p.total))
	}
}
