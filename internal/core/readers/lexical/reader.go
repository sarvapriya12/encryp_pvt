// Package lexical observes qualified calls in source languages without a full
// syntax reader. It deliberately does not infer arguments, receiver types or
// algorithms; scan coverage must mark these files as partial.
package lexical

import (
	"bytes"
	"context"

	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
)

var defaultLineComments = []string{"//"}

type Reader struct{}

func New() observe.Reader { return Reader{} }

// LexicalOnly marks the reader as one that sees calls and strings but has no
// syntax tree of its language, so the scan can report the coverage as partial.
func (Reader) LexicalOnly() {}

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	syn := lang.SyntaxFacts(f.Lang)
	lineComments := syn.LineComments
	if len(lineComments) == 0 {
		lineComments = defaultLineComments
	}
	var out []observe.Observation
	var quote byte
	var blockEnd string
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
			if blockEnd != "" {
				if has(line, i, blockEnd) {
					i += len(blockEnd)
					blockEnd = ""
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
				i += 4
				continue
			}
			if syn.BracketBlockComments && has(line, i, "[[") {
				blockEnd = "]]"
				i += 2
				continue
			}
			if !syn.NoSlashComments && has(line, i, "/*") {
				blockEnd = "*/"
				i += 2
				continue
			}
			if matchLineComment(lineComments, line, i) {
				break
			}
			if line[i] == '\'' || line[i] == '"' || line[i] == '`' {
				if line[i] == '\'' && !hasClosingQuote(line, i+1, '\'') {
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
