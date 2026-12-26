package python

import (
	"strings"
	"unicode/utf8"
)

// normalizeNewlines turns CRLF and lone CR into LF, as Python does for source text.
func normalizeNewlines(s string) string {
	if !strings.Contains(s, "\r") {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func parseHex(s string, n int) (rune, bool) {
	if len(s) < n {
		return 0, false
	}
	var v rune
	for i := 0; i < n; i++ {
		h := hexVal(s[i])
		if h < 0 {
			return 0, false
		}
		v = v*16 + rune(h)
	}
	return v, true
}

// decodeBody decodes the escapes of a string body. Raw strings keep their
// backslashes. Bytes escapes above 0x7f map to the code point with that value.
// Unknown escapes and \N{...} names are kept as written (names are not resolved).
func decodeBody(body string, raw, isBytes bool) string {
	body = normalizeNewlines(body)
	if raw || !strings.Contains(body, "\\") {
		return body
	}
	var b strings.Builder
	b.Grow(len(body))
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\\' || i+1 >= len(body) {
			b.WriteByte(c)
			continue
		}
		i++
		e := body[i]
		switch e {
		case '\n':
		case '\\', '\'', '"':
			b.WriteByte(e)
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'f':
			b.WriteByte(12)
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte(11)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			v := int(e - '0')
			j := i + 1
			for k := 0; k < 2 && j < len(body) && body[j] >= '0' && body[j] <= '7'; k++ {
				v = v*8 + int(body[j]-'0')
				j++
			}
			i = j - 1
			b.WriteRune(rune(v))
		case 'x':
			if v, ok := parseHex(body[i+1:], 2); ok {
				i += 2
				b.WriteRune(v)
			} else {
				b.WriteString("\\x")
			}
		case 'u', 'U':
			n := 4
			if e == 'U' {
				n = 8
			}
			if isBytes {
				b.WriteByte('\\')
				b.WriteByte(e)
				break
			}
			if v, ok := parseHex(body[i+1:], n); ok && utf8.ValidRune(v) {
				i += n
				b.WriteRune(v)
			} else {
				b.WriteByte('\\')
				b.WriteByte(e)
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(e)
		}
	}
	return b.String()
}

// unbrace turns {{ and }} of an f-string text segment into single braces.
func unbrace(s string) string {
	if !strings.Contains(s, "{{") && !strings.Contains(s, "}}") {
		return s
	}
	s = strings.ReplaceAll(s, "{{", "{")
	return strings.ReplaceAll(s, "}}", "}")
}

// maxLitValue bounds the text kept for one string literal.
const maxLitValue = 64 * 1024

func clipValue(s string) string {
	if len(s) <= maxLitValue {
		return s
	}
	cut := maxLitValue
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// isProse reports whether a string reads as a sentence: three or more words of
// which at least two are plain lowercase words. Such strings are never
// reported as stand-alone literals. The rule is about shape, not content.
func isProse(s string) bool {
	words := strings.Fields(s)
	if len(words) < 3 {
		return false
	}
	lower := 0
	for _, w := range words {
		w = strings.TrimRight(w, ".,;:!?)")
		w = strings.TrimLeft(w, "(")
		if len(w) < 2 {
			continue
		}
		ok := true
		for i := 0; i < len(w); i++ {
			if w[i] < 'a' || w[i] > 'z' {
				ok = false
				break
			}
		}
		if ok {
			lower++
		}
	}
	return lower >= 2
}
