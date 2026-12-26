package java

import (
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// decodeLiteral turns the source text of a Java string literal, text block or
// character literal (quotes included) into its decoded value. Anything that is
// not a well-formed literal is returned with its delimiters trimmed as well as
// possible; the function never panics.
func decodeLiteral(src string) string {
	switch {
	case strings.HasPrefix(src, `"""`):
		body := strings.TrimPrefix(src, `"""`)
		body = strings.TrimSuffix(body, `"""`)
		return unescape(stripTextBlock(body))
	case strings.HasPrefix(src, `"`):
		body := src[1:]
		if n := len(body); n > 0 && body[n-1] == '"' && !endsEscaped(body[:n-1]) {
			body = body[:n-1]
		}
		return unescape(body)
	case strings.HasPrefix(src, `'`):
		body := src[1:]
		if n := len(body); n > 0 && body[n-1] == '\'' && !endsEscaped(body[:n-1]) {
			body = body[:n-1]
		}
		return unescape(body)
	}
	return src
}

// endsEscaped reports whether s ends with an odd number of backslashes, which
// means a following quote is escaped and not a closing delimiter.
func endsEscaped(s string) bool {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

// stripTextBlock applies the Java text block rules (JLS 3.10.6) before escape
// processing: drop the opening line terminator, remove the common indentation
// (the closing delimiter line counts when it holds only white space) and strip
// trailing white space from every line.
func stripTextBlock(body string) string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	// The opening delimiter must be followed by white space and a line
	// terminator; drop up to and including that terminator.
	if i := strings.IndexByte(body, '\n'); i >= 0 && strings.TrimLeft(body[:i], " \t\f") == "" {
		body = body[i+1:]
	}
	lines := strings.Split(body, "\n")
	minIndent := -1
	for i, ln := range lines {
		blank := strings.TrimLeft(ln, " \t\f") == ""
		last := i == len(lines)-1
		if blank && !last {
			continue
		}
		ind := len(ln) - len(strings.TrimLeft(ln, " \t\f"))
		if blank && last {
			ind = len(ln)
		}
		if minIndent < 0 || ind < minIndent {
			minIndent = ind
		}
	}
	if minIndent < 0 {
		minIndent = 0
	}
	for i, ln := range lines {
		if len(ln) >= minIndent {
			ln = ln[minIndent:]
		} else {
			ln = strings.TrimLeft(ln, " \t\f")
		}
		lines[i] = strings.TrimRight(ln, " \t\f")
	}
	return strings.Join(lines, "\n")
}

// unescape decodes Java escape sequences. Unknown escapes are kept as written.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			i++
			continue
		}
		i++
		switch e := s[i]; e {
		case 'b':
			b.WriteByte('\b')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'n':
			b.WriteByte('\n')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case 's':
			b.WriteByte(' ')
			i++
		case '"', '\'', '\\':
			b.WriteByte(e)
			i++
		case '\n': // line continuation in text blocks
			i++
		case '0', '1', '2', '3', '4', '5', '6', '7':
			max := 2
			if e > '3' {
				max = 1
			}
			v := int(e - '0')
			i++
			for k := 0; k < max && i < len(s) && s[i] >= '0' && s[i] <= '7'; k++ {
				v = v*8 + int(s[i]-'0')
				i++
			}
			b.WriteRune(rune(v))
		case 'u':
			j := i
			for j < len(s) && s[j] == 'u' {
				j++
			}
			r, n := hex4(s[j:])
			if n == 0 {
				b.WriteString(`\u`)
				i++
				continue
			}
			i = j + n
			if utf16.IsSurrogate(r) && i+1 < len(s) && s[i] == '\\' && s[i+1] == 'u' {
				k := i + 1
				for k < len(s) && s[k] == 'u' {
					k++
				}
				if r2, n2 := hex4(s[k:]); n2 > 0 {
					if d := utf16.DecodeRune(r, r2); d != utf8.RuneError {
						b.WriteRune(d)
						i = k + n2
						continue
					}
				}
			}
			b.WriteRune(r)
		default:
			b.WriteByte('\\')
			b.WriteByte(e)
			i++
		}
	}
	return b.String()
}

// hex4 parses four hex digits at the start of s.
func hex4(s string) (rune, int) {
	if len(s) < 4 {
		return 0, 0
	}
	var v rune
	for i := 0; i < 4; i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			v = v*16 + rune(c-'0')
		case c >= 'a' && c <= 'f':
			v = v*16 + rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v*16 + rune(c-'A'+10)
		default:
			return 0, 0
		}
	}
	return v, 4
}
