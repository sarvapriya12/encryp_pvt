// Package cfamily contains syntax helpers shared by the C-like source readers.
// Language-specific readers decide which tokens constitute declarations,
// imports, calls, and configuration properties.
package cfamily

import (
	"bytes"
	"strconv"
	"strings"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/walk"
)

type Token struct {
	Text, Value string
	Kind        byte // i identifier, n number, s string, t interpolated string, p punctuation
	Start, End  int
	Line, Col   int
}

func identStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 128
}
func identPart(c byte) bool { return identStart(c) || c >= '0' && c <= '9' }

// MaskDisabled blanks C/C++ #if 0 sections while retaining byte offsets.
// Other preprocessor conditions stay live because their value is unknown.
func MaskDisabled(src []byte) []byte {
	out := append([]byte(nil), src...)
	li := walk.NewLineIndex(out)
	var stack []bool
	for n := 1; n <= li.Count(); n++ {
		line := li.Text(n)
		trim := strings.TrimSpace(string(line))
		switch {
		case strings.HasPrefix(trim, "#if 0") && (len(trim) == 5 || trim[5] == ' ' || trim[5] == '\t'):
			stack = append(stack, false)
		case strings.HasPrefix(trim, "#if ") || strings.HasPrefix(trim, "#ifdef") || strings.HasPrefix(trim, "#ifndef"):
			stack = append(stack, true)
		case strings.HasPrefix(trim, "#else") && len(stack) > 0:
			stack[len(stack)-1] = !stack[len(stack)-1]
		case strings.HasPrefix(trim, "#endif") && len(stack) > 0:
			stack = stack[:len(stack)-1]
		}
		active := true
		for _, v := range stack {
			if !v {
				active = false
				break
			}
		}
		if !active {
			for p := li.Start(n); p < li.Start(n)+len(line); p++ {
				out[p] = ' '
			}
		}
	}
	return out
}

func Lex(src []byte, lang string) []Token {
	var out []Token
	var scan func([]byte, int)
	scan = func(b []byte, base int) {
		for i := 0; i < len(b); {
			c := b[i]
			if c <= ' ' {
				i++
				continue
			}
			if c == '/' && i+1 < len(b) && b[i+1] == '/' {
				for i < len(b) && b[i] != '\r' && b[i] != '\n' {
					i++
				}
				continue
			}
			if c == '/' && i+1 < len(b) && b[i+1] == '*' {
				i += 2
				for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
					i++
				}
				if i+1 < len(b) {
					i += 2
				} else {
					i = len(b)
				}
				continue
			}
			start := i
			if identStart(c) {
				i++
				for i < len(b) && identPart(b[i]) {
					i++
				}
				// L"..", u"..", U".." and u8".." are string literals in C and C++:
				// drop the encoding prefix so the literal reads as its value.
				if (lang == "c" || lang == "cpp") && i < len(b) && (b[i] == '"' || b[i] == '\'') {
					switch string(b[start:i]) {
					case "L", "u", "U", "u8":
						continue
					}
				}
				out = append(out, Token{Text: observe.Sanitize(string(b[start:i])), Kind: 'i', Start: base + start, End: base + i})
				continue
			}
			if c >= '0' && c <= '9' {
				i++
				for i < len(b) && (identPart(b[i]) || b[i] == '.') {
					i++
				}
				out = append(out, Token{Text: observe.Sanitize(string(b[start:i])), Kind: 'n', Start: base + start, End: base + i})
				continue
			}
			if c == '\'' && lang == "rust" && !(i+2 < len(b) && b[i+2] == '\'') {
				i++
				out = append(out, Token{Text: "'", Kind: 'p', Start: base + start, End: base + i})
				continue
			}
			if c == '"' || c == '\'' || c == '`' {
				q := c
				interpolated := q == '`' || q == '"' && start > 0 && b[start-1] == '$'
				i++
				depth := 0
				holeStart := 0
				var holes [][2]int
				for i < len(b) {
					if b[i] == '\\' && i+1 < len(b) {
						i += 2
						continue
					}
					if interpolated {
						if depth == 0 && (q == '`' && b[i] == '$' && i+1 < len(b) && b[i+1] == '{' || q == '"' && b[i] == '{' && !(i+1 < len(b) && b[i+1] == '{')) {
							if q == '`' {
								i++
							}
							depth = 1
							holeStart = i + 1
							i++
							continue
						}
						if depth > 0 {
							if b[i] == '"' || b[i] == '\'' {
								inner := b[i]
								i++
								for i < len(b) {
									if b[i] == '\\' && i+1 < len(b) {
										i += 2
										continue
									}
									if b[i] == inner {
										i++
										break
									}
									i++
								}
								continue
							}
							if b[i] == '{' {
								depth++
							}
							if b[i] == '}' {
								depth--
								if depth == 0 {
									holes = append(holes, [2]int{holeStart, i})
								}
							}
							i++
							continue
						}
					}
					if b[i] == q {
						i++
						break
					}
					i++
				}
				raw := observe.Sanitize(string(b[start:i]))
				val := raw
				if len(raw) >= 2 && raw[len(raw)-1] == q {
					val = raw[1 : len(raw)-1]
				}
				if q == '"' {
					if decoded, err := strconv.Unquote(raw); err == nil {
						val = decoded
					}
				}
				kind := byte('s')
				if len(holes) > 0 {
					kind = 't'
				}
				out = append(out, Token{Text: raw, Value: observe.Sanitize(val), Kind: kind, Start: base + start, End: base + i})
				for _, h := range holes {
					scan(b[h[0]:h[1]], base+h[0])
				}
				continue
			}
			i++
			out = append(out, Token{Text: string(c), Kind: 'p', Start: base + start, End: base + i})
		}
	}
	scan(src, 0)
	li := walk.NewLineIndex(src)
	for i := range out {
		out[i].Line, out[i].Col = li.Position(out[i].Start)
	}
	return out
}

func Join(ts []Token) string {
	var b strings.Builder
	for _, t := range ts {
		b.WriteString(t.Text)
	}
	return b.String()
}

func Match(ts []Token, at int, left, right string) int {
	if at < 0 || at >= len(ts) || ts[at].Text != left {
		return -1
	}
	depth := 0
	for i := at; i < len(ts); i++ {
		if ts[i].Text == left {
			depth++
		}
		if ts[i].Text == right {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func SameLine(ts []Token, i, j int) bool {
	return i >= 0 && j >= 0 && i < len(ts) && j < len(ts) && ts[i].Line == ts[j].Line
}

func Raw(src []byte, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(src) {
		end = len(src)
	}
	if start > end {
		return ""
	}
	return observe.ClipRaw(string(src[start:end]))
}

func IsWord(t Token, s string) bool { return t.Kind == 'i' && t.Text == s }

func StartsLine(src []byte, t Token) bool {
	li := walk.NewLineIndex(src)
	line := li.Text(t.Line)
	col := t.Col - 1
	if col < 0 || col > len(line) {
		return false
	}
	return len(bytes.TrimSpace(line[:col])) == 0
}
