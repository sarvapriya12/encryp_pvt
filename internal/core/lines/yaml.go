package lines

import (
	"strconv"
	"strings"
)

// Entry is a plain scalar at a dotted mapping path.
type Entry struct {
	Key, Value, Raw string
	Line, Col       int
}

// Item is a plain item of a block sequence. Callers decide whether its value
// is a config lookup or a list observation.
type Item struct {
	Parent, Value, Raw string
	Line, Col          int
}

// Result counts every nonblank unsupported line, including lines inside an
// unsupported collection or block scalar.
type Result struct {
	Entries []Entry
	Items   []Item
	// Unresolved holds keys whose value this parser cannot represent (flow
	// collections, aliases, templates, block scalars). Value is the raw text.
	// A caller that matches keys against knowledge must still report them as
	// unknown; a caller that only looks values up ignores them.
	Unresolved []Entry
	Skipped    int
}

type level struct {
	indent int
	name   string
}

// ReadYAML keeps going after unsupported syntax so templates in one part of a
// file do not hide ordinary values elsewhere.
func ReadYAML(text string) Result {
	var result Result
	text = strings.TrimPrefix(text, "\ufeff")
	var stack []level
	var pending *Entry // an empty value is a section only if a child follows
	blockedIndent := -1
	blockScalarIndent := -1
	seen := map[string]int{}
	sequenceIndex := map[string]int{}
	lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n")
	flush := func() {
		if pending != nil {
			result.Entries = append(result.Entries, *pending)
			pending = nil
		}
	}
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if strings.HasPrefix(strings.TrimLeft(raw, " "), "\t") && pending != nil {
			pending = nil
		}
		if blockScalarIndent >= 0 {
			if indent > blockScalarIndent {
				result.Skipped++
				continue
			}
			blockScalarIndent = -1
		}
		if blockedIndent >= 0 {
			if indent > blockedIndent {
				result.Skipped++
				continue
			}
			blockedIndent = -1
		}
		indentlessItem := pending != nil && strings.HasPrefix(trimmed, "- ") && indent == pending.Col-1
		if pending != nil {
			if indentlessItem {
				pending = nil
			} else if indent <= pending.Col-1 {
				flush()
			} else {
				pending = nil
			}
		}
		if trimmed == "---" || trimmed == "..." || strings.HasPrefix(trimmed, "--- ") {
			flush()
			stack = nil
			seen = map[string]int{}
			sequenceIndex = map[string]int{}
			continue
		}
		if strings.ContainsRune(raw, '\t') {
			result.Skipped++
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent && !indentlessItem {
			stack = stack[:len(stack)-1]
		}
		path := func(key string) string {
			var b strings.Builder
			for _, s := range stack {
				if b.Len() > 0 && !strings.HasPrefix(s.name, "[") {
					b.WriteByte('.')
				}
				b.WriteString(s.name)
			}
			if key != "" {
				if b.Len() > 0 {
					b.WriteByte('.')
				}
				b.WriteString(key)
			}
			return b.String()
		}
		if strings.HasPrefix(trimmed, "- ") {
			item := strings.TrimSpace(trimmed[2:])
			if colon := yamlKeyEnd(item); colon >= 0 {
				parent := path("")
				index := sequenceIndex[parent]
				sequenceIndex[parent]++
				stack = append(stack, level{indent: indent, name: "[" + strconv.Itoa(index) + "]"})
				key, valid := yamlKey(item[:colon])
				value, scalar := plainScalar(strings.TrimSpace(item[colon+1:]))
				if valid && scalar && key != "" {
					entry := Entry{Key: path(key), Value: value, Raw: raw, Line: i + 1, Col: indent + 1}
					result.Entries = append(result.Entries, entry)
				} else {
					result.Skipped++
				}
			} else if value, ok := plainScalar(item); ok {
				result.Items = append(result.Items, Item{Parent: path(""), Value: value, Raw: raw, Line: i + 1, Col: indent + 1})
			} else {
				result.Skipped++
			}
			continue
		}
		colon := yamlKeyEnd(trimmed)
		if colon < 0 {
			result.Skipped++
			continue
		}
		key, ok := yamlKey(trimmed[:colon])
		if !ok || key == "" || key == "<<" {
			result.Skipped++
			continue
		}
		rest := strings.TrimSpace(trimmed[colon+1:])
		// An anchor alone on a section header (`name: &base`) only names the
		// section; its children are ordinary keys. An anchor in front of a value
		// stays unsupported.
		if strings.HasPrefix(rest, "&") && !strings.ContainsAny(rest, " \t") {
			rest = ""
		}
		entry := Entry{Key: path(key), Raw: raw, Line: i + 1, Col: indent + 1}
		if rest == "" || strings.HasPrefix(rest, "#") {
			stack = append(stack, level{indent: indent, name: key})
			pending = &entry
			continue
		}
		if strings.HasPrefix(rest, "|") || strings.HasPrefix(rest, ">") {
			result.Skipped++
			unresolved := entry
			unresolved.Value = rest
			result.Unresolved = append(result.Unresolved, unresolved)
			blockScalarIndent = indent
			continue
		}
		value, ok := plainScalar(rest)
		if !ok {
			result.Skipped++
			unresolved := entry
			unresolved.Value = rest
			result.Unresolved = append(result.Unresolved, unresolved)
			if strings.HasPrefix(rest, "*") {
				blockedIndent = indent
			}
			continue
		}
		entry.Value = value
		if previous, exists := seen[entry.Key]; exists {
			result.Entries[previous] = entry
		} else {
			seen[entry.Key] = len(result.Entries)
			result.Entries = append(result.Entries, entry)
		}
	}
	flush()
	return result
}

func yamlKey(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') {
		if s[len(s)-1] != s[0] {
			return "", false
		}
		return s[1 : len(s)-1], true
	}
	if strings.ContainsAny(s, "{}[]&*!%@`$") || strings.Contains(s, ": ") {
		return "", false
	}
	return s, true
}

func yamlKeyEnd(s string) int {
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		switch {
		case quote != 0:
			if s[i] == '\\' && quote == '"' {
				i++
			} else if s[i] == quote {
				quote = 0
			}
		case s[i] == '"' || s[i] == '\'':
			if i == 0 {
				quote = s[i]
			}
		case s[i] == ':' && (i+1 == len(s) || s[i+1] == ' '):
			return i
		}
	}
	return -1
}

func plainScalar(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	if s[0] == '"' || s[0] == '\'' {
		quote := s[0]
		for i := 1; i < len(s); i++ {
			if quote == '"' && s[i] == '\\' {
				i++
				continue
			}
			if s[i] == quote {
				rest := strings.TrimSpace(s[i+1:])
				if rest != "" && !strings.HasPrefix(rest, "#") {
					return "", false
				}
				value := s[1:i]
				return value, !strings.Contains(value, "$") && !strings.Contains(value, "{{")
			}
		}
		return "", false
	}
	if strings.ContainsAny(s[:1], "[{&*!%@`|>") || strings.ContainsAny(s, "${}[]") || strings.Contains(s, ": ") || strings.Contains(s, " &") || strings.Contains(s, " *") {
		return "", false
	}
	if n := strings.Index(s, " #"); n >= 0 {
		s = strings.TrimSpace(s[:n])
	}
	if s == "null" || s == "Null" || s == "NULL" || s == "~" {
		return "", true
	}
	return s, true
}
