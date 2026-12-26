// Package lexmask blanks comments (and optionally strings) out of source text
// while keeping every byte offset and newline, driven by the language table. It
// holds syntax knowledge only, so readers and the scan stage can share it.
package lexmask

import "encrypinv/internal/core/lang"

// DefaultLineComments is the line-comment marker of languages the table does not describe.
var DefaultLineComments = []string{"//"}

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

func identPart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$' || c >= '0' && c <= '9'
}

func isIdentPart(c byte, apostrophe bool) bool { return identPart(c) || (apostrophe && c == '\'') }

// Spec is the comment syntax of one language.
type Spec struct {
	LineComments  []string
	BlockStart    string
	BlockEnd      string
	Nested        bool
	BracketBlocks bool
}

// Rules derives the comment syntax of a language from the language table.
func Rules(fLang string, spec lang.CallSyntax) Spec {
	syn := lang.SyntaxFacts(fLang)
	comments := spec.LineComments
	if len(comments) == 0 {
		comments = syn.LineComments
	}
	if len(comments) == 0 {
		comments = DefaultLineComments
	}
	blockStart, blockEnd := spec.BlockCommentStart, spec.BlockCommentEnd
	if blockStart == "" && !spec.NoSlashComments && !syn.NoSlashComments {
		blockStart, blockEnd = "/*", "*/"
	}
	return Spec{
		LineComments:  comments,
		BlockStart:    blockStart,
		BlockEnd:      blockEnd,
		Nested:        spec.NestedBlockComments,
		BracketBlocks: syn.BracketBlockComments,
	}
}

// maskContent replaces comments (and optionally string/char literals) with spaces,
// preserving byte offsets and newline positions.
// Mask replaces comments (and optionally string/char literals) with spaces,
// preserving byte offsets and newline positions.
func Mask(content []byte, fLang string, spec lang.CallSyntax, maskStrings bool) []byte {
	cs := Rules(fLang, spec)
	out := make([]byte, len(content))
	copy(out, content)
	blockDepth := 0
	curStart, curEnd := cs.BlockStart, cs.BlockEnd
	nested := cs.Nested
	for i := 0; i < len(content); {
		if blockDepth > 0 {
			if nested && curStart != "" && has(content, i, curStart) {
				blockDepth++
				blankRange(out, i, i+len(curStart))
				i += len(curStart)
				continue
			}
			if curEnd != "" && has(content, i, curEnd) {
				blockDepth--
				blankRange(out, i, i+len(curEnd))
				i += len(curEnd)
				if blockDepth == 0 {
					curStart, curEnd, nested = cs.BlockStart, cs.BlockEnd, cs.Nested
				}
				continue
			}
			if content[i] != '\n' {
				out[i] = ' '
			}
			i++
			continue
		}
		if cs.BracketBlocks && has(content, i, "--[[") {
			curStart, curEnd, nested = "", "]]", false
			blockDepth = 1
			blankRange(out, i, i+4)
			i += 4
			continue
		}
		if cs.BracketBlocks && has(content, i, "[[") {
			curStart, curEnd, nested = "", "]]", false
			blockDepth = 1
			blankRange(out, i, i+2)
			i += 2
			continue
		}
		if cs.BlockStart != "" && cs.BlockEnd != "" && has(content, i, cs.BlockStart) {
			curStart, curEnd, nested = cs.BlockStart, cs.BlockEnd, cs.Nested
			blockDepth = 1
			blankRange(out, i, i+len(cs.BlockStart))
			i += len(cs.BlockStart)
			continue
		}
		if matchLineComment(cs.LineComments, content, i) {
			for i < len(content) && content[i] != '\n' {
				out[i] = ' '
				i++
			}
			continue
		}
		if content[i] == '\'' || content[i] == '"' || content[i] == '`' {
			q := content[i]
			if q == '\'' && spec.IdentApostrophe && i > 0 && isIdentPart(content[i-1], true) {
				i++
				continue
			}
			if q == '\'' && !hasClosingQuoteOnLine(content, i+1, '\'', spec.CaseInsensitive) {
				i++
				continue
			}
			end := ScanQuotedEnd(content, i, q, spec.CaseInsensitive)
			if maskStrings {
				blankRange(out, i, end)
			}
			i = end
			continue
		}
		i++
	}
	return out
}

func blankRange(b []byte, from, to int) {
	for k := from; k < to && k < len(b); k++ {
		if b[k] != '\n' {
			b[k] = ' '
		}
	}
}

func hasClosingQuoteOnLine(b []byte, start int, q byte, sqlDoubled bool) bool {
	for i := start; i < len(b) && b[i] != '\n'; i++ {
		if b[i] == '\\' && i+1 < len(b) && b[i+1] != '\n' {
			i++
			continue
		}
		if b[i] == q {
			if sqlDoubled && q == '\'' && i+1 < len(b) && b[i+1] == '\'' {
				i++
				continue
			}
			return true
		}
	}
	return false
}

func ScanQuotedEnd(b []byte, start int, q byte, sqlDoubled bool) int {
	i := start + 1
	for i < len(b) && b[i] != '\n' {
		if b[i] == '\\' && i+1 < len(b) && b[i+1] != '\n' {
			i += 2
			continue
		}
		if b[i] == q {
			if sqlDoubled && q == '\'' && i+1 < len(b) && b[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return i
}
