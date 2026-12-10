package config

import (
	"fmt"
	"strings"
)

// yaml.go: a small, strict reader for the subset of YAML that .encryp.yml
// uses. It is not a YAML library. It accepts:
//
//   - block mappings and block sequences, nested by indentation (spaces only)
//   - plain, "double quoted" and 'single quoted' scalars
//   - flow sequences of scalars on one line: [a, b, "c"]
//   - comments (#) on their own line or after whitespace behind a value
//   - one optional leading "---"
//
// and it refuses, with the line number, everything else: tabs, anchors and
// aliases (&x, *x), tags (!x), block scalars (| and >), flow mappings, merge
// keys, a second document, duplicate keys, a line that is neither a mapping
// entry nor a sequence item. A refused construct is an error, never skipped:
// a config file that is half understood must not be half applied.

type nodeKind int

const (
	nScalar nodeKind = iota
	nMap
	nSeq
)

type node struct {
	kind   nodeKind
	line   int
	text   string // scalar text (unquoted)
	quoted bool
	null   bool // "key:" with nothing after it

	keys     []string
	keyLines []int
	vals     []*node

	items []*node
}

func (n *node) get(key string) (*node, int, bool) {
	for i, k := range n.keys {
		if k == key {
			return n.vals[i], n.keyLines[i], true
		}
	}
	return nil, 0, false
}

type yline struct {
	no      int
	indent  int
	content string
}

type yparser struct {
	file  string
	lines []yline
	pos   int
}

func (p *yparser) errf(line int, format string, a ...any) error {
	return &Error{Problems: []Problem{{File: p.file, Line: line, Msg: fmt.Sprintf(format, a...)}}}
}

// parseYAML reads the document.
func parseYAML(file string, data []byte) (*node, error) {
	text := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	p := &yparser{file: file}
	seenDoc := false
	for i, raw := range strings.Split(text, "\n") {
		no := i + 1
		trimmedLeft := strings.TrimLeft(raw, " ")
		if strings.HasPrefix(trimmedLeft, "\t") {
			return nil, p.errf(no, "a tab is not allowed in the indentation; indent with spaces")
		}
		content, err := stripComment(trimmedLeft)
		if err != nil {
			return nil, p.errf(no, "%v", err)
		}
		content = strings.TrimRight(content, " \t")
		if content == "" {
			continue
		}
		if content == "---" && len(p.lines) == 0 && !seenDoc {
			seenDoc = true
			continue
		}
		if content == "---" || content == "..." || strings.HasPrefix(content, "--- ") {
			return nil, p.errf(no, "a second YAML document (%q) is not supported", content)
		}
		p.lines = append(p.lines, yline{no: no, indent: len(raw) - len(trimmedLeft), content: content})
	}
	if len(p.lines) == 0 {
		return &node{kind: nMap, line: 1}, nil
	}
	root, err := p.block(p.lines[0].indent)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		l := p.lines[p.pos]
		return nil, p.errf(l.no, "unexpected indentation (%d spaces)", l.indent)
	}
	return root, nil
}

// stripComment removes a trailing comment: a '#' at the start of the text or
// after whitespace, outside quotes.
func stripComment(s string) (string, error) {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == '\\' && q == '"' {
				i++
			} else if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			// a quote starts a quoted scalar only at the start of a token
			if i == 0 || s[i-1] == ' ' || s[i-1] == '[' || s[i-1] == ',' || s[i-1] == ':' {
				q = c
			}
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return s[:i], nil
		}
	}
	if q != 0 {
		return "", fmt.Errorf("unterminated quoted string")
	}
	return s, nil
}

func (p *yparser) block(indent int) (*node, error) {
	l := p.lines[p.pos]
	if l.content == "-" || strings.HasPrefix(l.content, "- ") {
		return p.seq(indent)
	}
	return p.mapping(indent)
}

func (p *yparser) mapping(indent int) (*node, error) {
	first := p.lines[p.pos]
	n := &node{kind: nMap, line: first.no}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, p.errf(l.no, "unexpected indentation (%d spaces, this mapping is at %d)", l.indent, indent)
		}
		if l.content == "-" || strings.HasPrefix(l.content, "- ") {
			return nil, p.errf(l.no, "a sequence item where a \"key: value\" entry is expected")
		}
		key, rest, err := p.splitEntry(l)
		if err != nil {
			return nil, err
		}
		for _, k := range n.keys {
			if k == key {
				return nil, p.errf(l.no, "duplicate key %q", key)
			}
		}
		p.pos++
		var val *node
		if rest == "" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				val, err = p.block(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
			} else if p.pos < len(p.lines) && p.lines[p.pos].indent == indent && (p.lines[p.pos].content == "-" || strings.HasPrefix(p.lines[p.pos].content, "- ")) {
				// "key:" followed by a sequence at the same indentation
				val, err = p.seq(indent)
				if err != nil {
					return nil, err
				}
			} else {
				val = &node{kind: nScalar, line: l.no, null: true}
			}
		} else {
			val, err = p.value(l.no, rest)
			if err != nil {
				return nil, err
			}
		}
		n.keys = append(n.keys, key)
		n.keyLines = append(n.keyLines, l.no)
		n.vals = append(n.vals, val)
	}
	return n, nil
}

func (p *yparser) seq(indent int) (*node, error) {
	first := p.lines[p.pos]
	n := &node{kind: nSeq, line: first.no}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, p.errf(l.no, "unexpected indentation (%d spaces, this sequence is at %d)", l.indent, indent)
		}
		if !(l.content == "-" || strings.HasPrefix(l.content, "- ")) {
			break
		}
		rest := strings.TrimLeft(strings.TrimPrefix(l.content, "-"), " ")
		offset := len(l.content) - len(rest)
		if rest == "" {
			p.pos++
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				v, err := p.block(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				n.items = append(n.items, v)
			} else {
				n.items = append(n.items, &node{kind: nScalar, line: l.no, null: true})
			}
			continue
		}
		if isEntry(rest) {
			// "- key: value": the item is a mapping whose first line is this one
			p.lines[p.pos] = yline{no: l.no, indent: indent + offset, content: rest}
			v, err := p.mapping(indent + offset)
			if err != nil {
				return nil, err
			}
			n.items = append(n.items, v)
			continue
		}
		p.pos++
		v, err := p.value(l.no, rest)
		if err != nil {
			return nil, err
		}
		n.items = append(n.items, v)
	}
	return n, nil
}

// isEntry reports whether text is "key: ..." (a mapping entry) rather than a
// scalar.
func isEntry(text string) bool {
	if text == "" || text[0] == '[' || text[0] == '{' {
		return false
	}
	return entryColon(text) >= 0
}

// entryColon finds the ':' that ends a mapping key.
func entryColon(s string) int {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == '\\' && q == '"' {
				i++
			} else if c == q {
				q = 0
			}
		case (c == '"' || c == '\'') && i == 0:
			q = c
		case c == ':' && (i+1 == len(s) || s[i+1] == ' '):
			return i
		}
	}
	return -1
}

func (p *yparser) splitEntry(l yline) (key, rest string, err error) {
	c := entryColon(l.content)
	if c < 0 {
		return "", "", p.errf(l.no, "expected \"key: value\", got %q", clip(l.content))
	}
	rawKey := strings.TrimSpace(l.content[:c])
	if rawKey == "" {
		return "", "", p.errf(l.no, "empty key")
	}
	switch rawKey[0] {
	case '&', '*', '!', '?', '[', '{', '|', '>', '%', '@', '`':
		return "", "", p.errf(l.no, "unsupported YAML key %q (anchors, aliases, tags and complex keys are not supported)", clip(rawKey))
	}
	if rawKey == "<<" {
		return "", "", p.errf(l.no, "merge keys (<<) are not supported")
	}
	key, err = p.unquote(l.no, rawKey)
	if err != nil {
		return "", "", err
	}
	return key, strings.TrimSpace(l.content[c+1:]), nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func (p *yparser) unquote(line int, s string) (string, error) {
	if s == "" {
		return "", nil
	}
	switch s[0] {
	case '"':
		if len(s) < 2 || s[len(s)-1] != '"' {
			return "", p.errf(line, "unterminated or trailing text after a quoted string: %s", clip(s))
		}
		var b strings.Builder
		in := s[1 : len(s)-1]
		for i := 0; i < len(in); i++ {
			if in[i] != '\\' {
				b.WriteByte(in[i])
				continue
			}
			i++
			if i >= len(in) {
				return "", p.errf(line, "dangling backslash in %s", clip(s))
			}
			switch in[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case '"', '\\', '/':
				b.WriteByte(in[i])
			default:
				return "", p.errf(line, "unsupported escape \\%c in %s", in[i], clip(s))
			}
		}
		return b.String(), nil
	case '\'':
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return "", p.errf(line, "unterminated or trailing text after a quoted string: %s", clip(s))
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	return s, nil
}

// value reads an inline value: a scalar or a flow sequence of scalars.
func (p *yparser) value(line int, s string) (*node, error) {
	switch s[0] {
	case '|', '>':
		return nil, p.errf(line, "block scalars (| and >) are not supported")
	case '&', '*', '!':
		return nil, p.errf(line, "anchors, aliases and tags are not supported: %s", clip(s))
	case '{':
		return nil, p.errf(line, "flow mappings ({...}) are not supported; use an indented block")
	case '[':
		return p.flowSeq(line, s)
	case '%', '@', '`':
		return nil, p.errf(line, "reserved YAML indicator %q at the start of a value", s[:1])
	}
	if s[0] != '"' && s[0] != '\'' && entryColon(s) >= 0 {
		return nil, p.errf(line, "a nested mapping must start on its own indented line (found %q)", clip(s))
	}
	text, err := p.unquote(line, s)
	if err != nil {
		return nil, err
	}
	return &node{kind: nScalar, line: line, text: text, quoted: s[0] == '"' || s[0] == '\''}, nil
}

func (p *yparser) flowSeq(line int, s string) (*node, error) {
	if s[len(s)-1] != ']' {
		return nil, p.errf(line, "a flow sequence must close on the same line: %s", clip(s))
	}
	inner := s[1 : len(s)-1]
	n := &node{kind: nSeq, line: line}
	var parts []string
	var q byte
	start := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case q != 0:
			if c == '\\' && q == '"' {
				i++
			} else if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '[' || c == '{':
			return nil, p.errf(line, "nested flow collections are not supported: %s", clip(s))
		case c == ',':
			parts = append(parts, inner[start:i])
			start = i + 1
		}
	}
	parts = append(parts, inner[start:])
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			if i == len(parts)-1 && len(parts) > 1 {
				continue // trailing comma
			}
			if len(parts) == 1 {
				break // []
			}
			return nil, p.errf(line, "empty item in the flow sequence %s", clip(s))
		}
		v, err := p.value(line, part)
		if err != nil {
			return nil, err
		}
		if v.kind != nScalar {
			return nil, p.errf(line, "a flow sequence holds scalars only")
		}
		n.items = append(n.items, v)
	}
	return n, nil
}
