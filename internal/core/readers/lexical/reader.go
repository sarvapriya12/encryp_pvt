// Package lexical observes qualified calls in source languages without a full
// syntax reader. It deliberately does not infer arguments, receiver types or
// algorithms; scan coverage must mark these files as partial.
package lexical

import (
	"bytes"
	"context"
	"strings"

	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/lexmask"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readerdata"
)

var defaultLineComments = lexmask.DefaultLineComments

type Reader struct {
	data      readerdata.Data
	libraries map[string]map[string]bool
}

func New() observe.Reader { return Reader{} }

// WithData configures the reader with knowledge-sourced reference symbols.
func (r Reader) WithData(d readerdata.Data) observe.Reader {
	r.data = d
	return r
}

// WithImportLibraries supplies the namespaces of the active binding data.
// The reader uses them only to decide whether a short type call is covered by
// an import; it does not know which names are cryptographic.
func (r Reader) WithImportLibraries(libraries map[string][]string) observe.Reader {
	r.libraries = make(map[string]map[string]bool, len(libraries))
	for language, paths := range libraries {
		r.libraries[language] = make(map[string]bool, len(paths))
		for _, path := range paths {
			r.libraries[language][strings.ToLower(path)] = true
		}
	}
	return r
}

// LexicalOnly marks the reader as one that sees calls and strings but has no
// syntax tree of its language, so the scan can report the coverage as partial.
func (Reader) LexicalOnly() {}

func (r Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if len(lang.Get(f.Lang).Calls.Separators) > 0 && r.libraries != nil {
		facts := lang.Get(f.Lang)
		vocab := facts.Calls.BindingLang
		if vocab == "" {
			vocab = facts.ObsLang
		}
		if vocab == "" {
			vocab = f.Lang
		}
		extra, err := readSyntax(ctx, f, facts.Calls, r.libraries[vocab], r.data.References[vocab])
		if err != nil {
			return nil, err
		}
		for i := range extra {
			extra[i].BindingLang = vocab
		}
		if facts.Calls.SoleReader {
			return extra, nil
		}
		legacy, err := (Reader{}).Read(ctx, f)
		if err != nil {
			return nil, err
		}
		out := legacy[:0:0]
		for _, old := range legacy {
			// A dotted spelling of a library that requires an atom prefix
			// could be a local variable. Other dotted calls remain observable.
			if facts.Calls.ModuleAtomPrefix != "" {
				root, _, _ := strings.Cut(strings.ToLower(old.Symbol), ".")
				ambiguous := false
				for lib := range r.libraries[vocab] {
					if strings.TrimPrefix(lib, facts.Calls.ModuleAtomPrefix) == root {
						ambiguous = true
						break
					}
				}
				if ambiguous {
					continue
				}
			}
			replaced := false
			for _, next := range extra {
				if old.Kind == observe.KindCall && next.Kind == observe.KindCall && old.Line == next.Line && old.Col == next.Col {
					replaced = true
					break
				}
			}
			if !replaced {
				out = append(out, old)
			}
		}
		out = append(out, extra...)
		observe.Sort(out)
		return out, nil
	}
	syn := lang.SyntaxFacts(f.Lang)
	calls := lang.Get(f.Lang).Calls
	lineComments := syn.LineComments
	if len(lineComments) == 0 {
		lineComments = calls.LineComments
	}
	if len(lineComments) == 0 {
		lineComments = defaultLineComments
	}
	var out []observe.Observation
	var quote byte
	var blockEnd string
	blockDepth := 0
	for lineNo, offset := 1, 0; offset <= len(f.Content); lineNo++ {
		next := bytes.IndexByte(f.Content[offset:], '\n')
		end := len(f.Content)
		if next >= 0 {
			end = offset + next
		}
		line := f.Content[offset:end]
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for i := 0; i < len(line); {
			if i&4095 == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			if blockDepth > 0 {
				if calls.NestedBlockComments && calls.BlockCommentStart != "" && has(line, i, calls.BlockCommentStart) {
					blockDepth++
					i += len(calls.BlockCommentStart)
				} else if has(line, i, blockEnd) {
					blockDepth--
					i += len(blockEnd)
					if blockDepth == 0 {
						blockEnd = ""
					}
				} else {
					i++
				}
				continue
			}
			if quote != 0 {
				if line[i] == '\\' && i+1 < len(line) {
					i += 2
					continue
				}
				if line[i] == quote {
					quote = 0
				}
				i++
				continue
			}
			if syn.BracketBlockComments && has(line, i, "--[[") {
				blockEnd = "]]"
				blockDepth = 1
				i += 4
				continue
			}
			if syn.BracketBlockComments && has(line, i, "[[") {
				blockEnd = "]]"
				blockDepth = 1
				i += 2
				continue
			}
			if calls.BlockCommentStart != "" && calls.BlockCommentEnd != "" && has(line, i, calls.BlockCommentStart) {
				blockEnd = calls.BlockCommentEnd
				blockDepth = 1
				i += len(calls.BlockCommentStart)
				continue
			}
			if !syn.NoSlashComments && !calls.NoSlashComments && has(line, i, "/*") {
				blockEnd = "*/"
				blockDepth = 1
				i += 2
				continue
			}
			if matchLineComment(lineComments, line, i) {
				break
			}
			if line[i] == '\'' || line[i] == '"' || line[i] == '`' {
				if line[i] == '\'' && ((calls.IdentApostrophe && i > 0 && identPart(line[i-1])) || !hasClosingQuote(line, i+1, '\'')) {
					i++
					continue
				}
				quote = line[i]
				i++
				continue
			}
			if !identStart(line[i]) || i > 0 && identPart(line[i-1]) {
				i++
				continue
			}
			start := i
			i = identEnd(line, i)
			qualified := false
			for i < len(line) && line[i] == '.' && i+1 < len(line) && identStart(line[i+1]) {
				qualified = true
				i = identEnd(line, i+1)
			}
			if !qualified {
				continue
			}
			end := i
			for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
				i++
			}
			if i < len(line) && line[i] == '(' {
				o := f.New(observe.KindCall, lineNo, start+1)
				o.Symbol = string(line[start:end])
				o.Raw = observe.ClipRaw(string(line[start : i+1]))
				o.MaxConfidence = "low"
				out = append(out, o)
			}
		}
		if quote == '\'' || quote == '"' {
			quote = 0
		}
		if next < 0 {
			break
		}
		offset = end + 1
	}
	observe.Sort(out)
	return out, nil
}

func hasClosingQuote(line []byte, start int, q byte) bool {
	for i := start; i < len(line); i++ {
		if line[i] == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if line[i] == q {
			return true
		}
	}
	return false
}

func has(line []byte, i int, s string) bool {
	return i+len(s) <= len(line) && string(line[i:i+len(s)]) == s
}

func matchLineComment(markers []string, line []byte, i int) bool {
	for _, m := range markers {
		if has(line, i, m) {
			return true
		}
	}
	return false
}

func identStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$'
}

func identPart(c byte) bool { return identStart(c) || c >= '0' && c <= '9' }

func identEnd(line []byte, i int) int {
	for i < len(line) && identPart(line[i]) {
		i++
	}
	return i
}
