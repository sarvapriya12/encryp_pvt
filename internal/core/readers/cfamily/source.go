package cfamily

import (
	"context"
	"fmt"
	"strings"

	"encrypinv/internal/core/observe"
)

type Constant struct{ Value, Provenance string }

// Source is a per-file observation builder. It never changes the input bytes.
type Source struct {
	// ObjectProperties turns on objectProperties for languages with object
	// literals (JavaScript, TypeScript).
	ObjectProperties bool
	File             observe.File
	Tokens           []Token
	Constants        map[string]Constant
	Aliases          map[string]string
	Obs              []observe.Observation
	definitions      map[int]bool
	functions        map[int]string
	seen             map[string]bool
}

func New(f observe.File, masked []byte) *Source {
	if masked == nil {
		masked = f.Content
	}
	ts := Lex(masked, f.Lang)
	defs, functions := Scopes(ts)
	return &Source{File: f, Tokens: ts, Constants: map[string]Constant{}, Aliases: map[string]string{}, definitions: defs, functions: functions, seen: map[string]bool{}}
}

func (s *Source) Add(kind observe.Kind, i int, symbol, value string, args []observe.Arg, raw string) {
	if i < 0 || i >= len(s.Tokens) {
		return
	}
	t := s.Tokens[i]
	if symbol == "" && kind != observe.KindLiteral {
		return
	}
	o := s.File.New(kind, t.Line, t.Col)
	o.Function = s.functions[i]
	o.Symbol = observe.Sanitize(symbol)
	o.Value = observe.Sanitize(value)
	o.Args = args
	o.Raw = observe.ClipRaw(raw)
	key := fmt.Sprintf("%s:%d:%d:%s", kind, o.Line, o.Col, o.Symbol)
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	s.Obs = append(s.Obs, o)
}

func (s *Source) Raw(i, j int) string {
	if i < 0 || j < 0 || i >= len(s.Tokens) || j >= len(s.Tokens) || j < i {
		return ""
	}
	return Raw(s.File.Content, s.Tokens[i].Start, s.Tokens[j].End)
}

func (s *Source) Finish() []observe.Observation { observe.Sort(s.Obs); return s.Obs }

func (s *Source) Qualified(name string) string {
	cut := len(name)
	if n := strings.Index(name, "."); n >= 0 && n < cut {
		cut = n
	}
	if n := strings.Index(name, "::"); n >= 0 && n < cut {
		cut = n
	}
	if n := strings.Index(name, "("); n >= 0 && n < cut {
		cut = n
	}
	if q := s.Aliases[name[:cut]]; q != "" {
		return q + name[cut:]
	}
	return name
}

func (s *Source) Define(name string, value []Token, i int) bool {
	if name == "" || len(value) == 0 {
		return false
	}
	v, ok, _ := s.Fold(value)
	if !ok {
		return false
	}
	s.Constants[name] = Constant{Value: v, Provenance: fmt.Sprintf("const %s at %s:%d", name, s.File.Path, s.Tokens[i].Line)}
	s.Add(observe.KindConstant, i, name, v, nil, s.Raw(i, i+len(value)))
	return true
}

// Fold handles one literal, a previously declared constant, or a sequence of
// string/number literals joined with +. It never evaluates arbitrary code.
func (s *Source) Fold(ts []Token) (string, bool, string) {
	if len(ts) == 0 {
		return "", false, ""
	}
	var b strings.Builder
	usedConst := false
	for i, t := range ts {
		if i%2 == 1 {
			if t.Text != "+" {
				return "", false, ""
			}
			continue
		}
		switch {
		case t.Kind == 's':
			b.WriteString(t.Value)
		case t.Kind == 'n':
			b.WriteString(t.Text)
		case t.Text == "true" || t.Text == "false" || t.Text == "null":
			b.WriteString(t.Text)
		case t.Kind == 'i':
			c, ok := s.Constants[t.Text]
			if !ok {
				return "", false, ""
			}
			usedConst = true
			b.WriteString(c.Value)
		default:
			return "", false, ""
		}
	}
	if len(ts)%2 == 0 {
		return "", false, ""
	}
	prov := "folded literals at " + s.File.Path
	if usedConst {
		prov = "folded constants at " + s.File.Path
	}
	return b.String(), true, prov
}

func (s *Source) Argument(ts []Token) observe.Arg {
	for len(ts) > 0 && (ts[0].Text == "&" || ts[0].Text == "*" || ts[0].Text == "mut") {
		ts = ts[1:]
	}
	if len(ts) == 0 {
		return observe.Arg{Kind: observe.ArgUnknown, Value: ""}
	}
	if len(ts) == 1 {
		t := ts[0]
		switch {
		case t.Kind == 's':
			return observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: t.Value}
		case t.Kind == 'n':
			return observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: t.Text}
		case t.Text == "true" || t.Text == "false":
			return observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitBool, Value: t.Text}
		case t.Text == "null" || t.Text == "nil" || t.Text == "nullptr":
			return observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitNull, Value: t.Text}
		}
		if t.Kind == 'i' {
			a := observe.Arg{Kind: observe.ArgIdentifier, Value: t.Text}
			if c, ok := s.Constants[t.Text]; ok && c.Value != "" {
				a.Resolved = c.Value
				a.Provenance = c.Provenance
			}
			return a
		}
	}
	if v, ok, p := s.Fold(ts); ok && v != "" {
		return observe.Arg{Kind: observe.ArgExpression, Value: observe.ClipRaw(Join(ts)), Resolved: v, Provenance: p}
	}
	qualified := true
	for _, t := range ts {
		if t.Kind != 'i' && t.Text != "." && t.Text != ":" {
			qualified = false
			break
		}
	}
	if qualified {
		return observe.Arg{Kind: observe.ArgIdentifier, Value: Join(ts)}
	}
	return observe.Arg{Kind: observe.ArgExpression, Value: observe.ClipRaw(Join(ts))}
}

func (s *Source) Arguments(ts []Token) []observe.Arg {
	var out []observe.Arg
	start, par, brace, bracket, angle := 0, 0, 0, 0, 0
	flush := func(end int) {
		if end <= start {
			return
		}
		part := ts[start:end]
		name := ""
		if len(part) > 2 && part[0].Kind == 'i' && (part[1].Text == ":" || part[1].Text == "=") {
			name = part[0].Text
			part = part[2:]
		}
		a := s.Argument(part)
		a.Name = name
		out = append(out, a)
	}
	for i, t := range ts {
		if t.Text == "," && par == 0 && brace == 0 && bracket == 0 && angle == 0 {
			flush(i)
			start = i + 1
			continue
		}
		switch t.Text {
		case "(":
			par++
		case ")":
			par--
		case "{":
			brace++
		case "}":
			brace--
		case "[":
			bracket++
		case "]":
			bracket--
		case "<":
			angle++
		case ">":
			if angle > 0 {
				angle--
			}
		}
	}
	flush(len(ts))
	return out
}

// objectProperties returns the "key: value" pairs of object-literal arguments
// as named arguments, so that a rule can read crypto.subtle's {name: "ECDSA"}.
// They follow the positional arguments, whose indices do not change.
func (s *Source) objectProperties(ts []Token) []observe.Arg {
	var out []observe.Arg
	depth := 0
	for i := 0; i < len(ts); i++ {
		switch ts[i].Text {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case "{":
			if depth != 0 || (i > 0 && ts[i-1].Text != ",") {
				depth++
				continue
			}
			end := Match(ts, i, "{", "}")
			if end < 0 {
				return out
			}
			for _, a := range s.Arguments(ts[i+1 : end]) {
				if a.Name != "" {
					out = append(out, a)
				}
			}
			i = end
		case "}":
			depth--
		}
	}
	return out
}

// ValueEnd finds the end of one initializer without consuming its separator.
func ValueEnd(ts []Token, start int) int {
	par, brace, bracket := 0, 0, 0
	for i := start; i < len(ts); i++ {
		t := ts[i].Text
		if par == 0 && brace == 0 && bracket == 0 && (t == "," || t == ";" || t == "}") {
			return i
		}
		switch t {
		case "(":
			par++
		case ")":
			if par == 0 {
				return i
			}
			par--
		case "{":
			brace++
		case "}":
			if brace > 0 {
				brace--
			}
		case "[":
			bracket++
		case "]":
			if bracket > 0 {
				bracket--
			}
		}
	}
	return len(ts)
}

func Scopes(ts []Token) (map[int]bool, map[int]string) {
	defs := map[int]bool{}
	open := map[int]string{}
	for i := 0; i+1 < len(ts); i++ {
		if ts[i].Kind != 'i' || ts[i+1].Text != "(" {
			continue
		}
		close := Match(ts, i+1, "(", ")")
		if close < 0 {
			continue
		}
		decl := i > 0 && (ts[i-1].Text == "fn" || ts[i-1].Text == "function")
		if !decl && i > 0 && (ts[i-1].Kind == 'i' || ts[i-1].Text == "*" || ts[i-1].Text == ">" || ts[i-1].Text == "]") {
			for j := close + 1; j < len(ts) && j < close+6; j++ {
				if ts[j].Text == "{" {
					decl = true
					break
				}
				if ts[j].Text == ";" || ts[j].Text == "=" {
					break
				}
			}
		}
		if !decl {
			continue
		}
		defs[i] = true
		for j := close + 1; j < len(ts) && j < close+32; j++ {
			if ts[j].Text == ";" {
				break
			}
			if ts[j].Text == "{" {
				open[j] = ts[i].Text
				break
			}
		}
	}
	fn := map[int]string{}
	var stack []string
	current := ""
	for i, t := range ts {
		if t.Text == "{" {
			stack = append(stack, current)
			if name := open[i]; name != "" {
				current = name
			}
		}
		fn[i] = current
		if t.Text == "}" && len(stack) > 0 {
			current = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
		}
	}
	return defs, fn
}

func (s *Source) IsDefinition(i int) bool { return s.definitions[i] }

// Calls emits one observation for each call expression. A chain retains its
// receiver spelling, while arguments are independently scanned for calls.
func (s *Source) Calls(ctx context.Context, skip map[int]bool) error {
	ts := s.Tokens
	for i := 0; i < len(ts); i++ {
		if i%256 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if ts[i].Kind != 'i' || s.definitions[i] || skip[i] {
			continue
		}
		if i > 0 && (ts[i-1].Text == "." || ts[i-1].Text == ":") {
			continue
		}
		if ts[i].Text == "if" || ts[i].Text == "for" || ts[i].Text == "while" || ts[i].Text == "switch" || ts[i].Text == "catch" || ts[i].Text == "sizeof" || ts[i].Text == "new" {
			continue
		}
		name := ts[i].Text
		end := i + 1
		for end < len(ts) {
			if ts[end].Text == "." && end+1 < len(ts) && ts[end+1].Kind == 'i' {
				name += "." + ts[end+1].Text
				end += 2
				continue
			}
			if ts[end].Text == ":" && end+2 < len(ts) && ts[end+1].Text == ":" && ts[end+2].Kind == 'i' {
				name += "::" + ts[end+2].Text
				end += 3
				continue
			}
			if ts[end].Text == "<" {
				if close := Match(ts, end, "<", ">"); close >= 0 && close+1 < len(ts) && ts[close+1].Text == "(" {
					name += Join(ts[end : close+1])
					end = close + 1
					continue
				}
			}
			if ts[end].Text == ":" && end+2 < len(ts) && ts[end+1].Text == ":" && ts[end+2].Text == "<" {
				if close := Match(ts, end+2, "<", ">"); close >= 0 && close+1 < len(ts) && ts[close+1].Text == "(" {
					name += Join(ts[end : close+1])
					end = close + 1
					continue
				}
			}
			if ts[end].Text != "(" {
				break
			}
			close := Match(ts, end, "(", ")")
			if close < 0 {
				break
			}
			args := s.Arguments(ts[end+1 : close])
			if s.ObjectProperties {
				args = append(args, s.objectProperties(ts[end+1:close])...)
			}
			s.Add(observe.KindCall, i, s.Qualified(name), "", args, s.Raw(i, close))
			end = close + 1
			if end+1 < len(ts) && ts[end].Text == "." && ts[end+1].Kind == 'i' {
				name += "()." + ts[end+1].Text
				end += 2
				continue
			}
			break
		}
	}
	return nil
}
