package cfamily

import (
	"path"
	"strings"
)

// IsHeader reports the conventional C/C++ header extensions. Prototypes in
// implementation files remain ambiguous to this token reader.
func IsHeader(file string) bool {
	switch strings.ToLower(path.Ext(file)) {
	case ".h", ".hh", ".hpp", ".hxx":
		return true
	}
	return false
}

// CDeclarationCalls identifies typed C/C++ function declarations that the
// token scanner would otherwise mistake for calls. Ambiguous forms stay calls.
func CDeclarationCalls(ts []Token) map[int]bool {
	skip := map[int]bool{}
	for i := 1; i+1 < len(ts); i++ {
		if ts[i].Kind != 'i' || ts[i+1].Text != "(" {
			continue
		}
		close := Match(ts, i+1, "(", ")")
		if close < 0 || close+1 >= len(ts) || (ts[close+1].Text != ";" && ts[close+1].Text != "{") {
			continue
		}
		start := i
		for start > 0 && ts[start-1].Text != ";" && ts[start-1].Text != "{" && ts[start-1].Text != "}" && ts[start-1].Text != "#" {
			start--
		}
		if start > 0 && ts[start-1].Text == "#" {
			for start < i && ts[start].Line == ts[start-1].Line {
				start++
			}
		}
		prefix := ts[start:i]
		typed := false
		invalid := false
		for _, t := range prefix {
			if t.Kind == 'i' && t.Text != "return" && t.Text != "if" && t.Text != "while" && t.Text != "for" {
				typed = true
			}
			if t.Text == "=" || t.Text == "." || t.Text == "return" || t.Text == "if" || t.Text == "while" || t.Text == "for" {
				invalid = true
			}
		}
		if !typed || invalid || !typedParameters(ts[i+2:close]) {
			continue
		}
		skip[i] = true
	}
	return skip
}

func typedParameters(ts []Token) bool {
	if len(ts) == 0 || len(ts) == 1 && ts[0].Text == "void" {
		return true
	}
	start := 0
	for j := 0; j <= len(ts); j++ {
		if j < len(ts) && ts[j].Text != "," {
			continue
		}
		part := ts[start:j]
		if len(part) == 0 {
			return false
		}
		ident, typed := 0, false
		for _, t := range part {
			if t.Kind == 'i' {
				ident++
			}
			if t.Text == "*" || t.Text == "&" || t.Text == "[" || t.Text == "const" || t.Text == "struct" || t.Text == "unsigned" || t.Text == "signed" || cTypeWord[t.Text] {
				typed = true
			}
		}
		if ident == 0 || (ident == 1 && !typed) {
			return false
		}
		start = j + 1
	}
	return true
}

var cTypeWord = map[string]bool{
	"void": true, "bool": true, "char": true, "short": true, "int": true,
	"long": true, "float": true, "double": true, "size_t": true,
}
