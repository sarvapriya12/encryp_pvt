package scan

import (
	"context"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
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
	"encrypinv/internal/core/walk"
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

// configurable is implemented by a reader that takes the lists and rules it
// needs (names of hashes, ciphers and protocols) from the knowledge base
// instead of holding them in code.
type configurable interface {
	WithData(readerdata.Data) observe.Reader
}

// DefaultReaders returns the source, config, manifest and PEM readers.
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
	p, wres, err := newPipeline(ctx, root, kb, rd, opts)
	if err != nil {
		return nil, err
	}
	var repo *resolve.Repo
	if !opts.NoResolve {
		sums := p.summaries(wres.Files)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		repo = p.buildRepo(wres.Files, sums)
	}
	results := p.matchFiles(wres.Files, repo)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return p.finish(wres, results, repo), nil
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
