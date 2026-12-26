// Package batch extracts syntax observations from Windows cmd scripts. It does
// not expand variables or run commands.
package batch

import (
	"bytes"
	"context"
	"strings"

	"encrypinv/internal/core/observe"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	var out []observe.Observation
	for i, line := range bytes.Split(f.Content, []byte{'\n'}) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		trimmed := strings.TrimSpace(string(line))
		lower := strings.ToLower(trimmed)
		if lower == "" || strings.HasPrefix(lower, "rem ") || lower == "rem" || strings.HasPrefix(lower, "::") || strings.HasPrefix(lower, "@rem ") {
			continue
		}
		// A single % or ! delimits a cmd variable expansion. %% is an
		// escaped percent in batch files and is not an expansion here.
		for col := 0; col < len(line); col++ {
			mark := line[col]
			if mark != '%' && mark != '!' {
				continue
			}
			if col+1 < len(line) && line[col+1] == mark {
				col++
				continue
			}
			end := bytes.IndexByte(line[col+1:], mark)
			if end < 0 {
				continue
			}
			end += col + 1
			if strings.EqualFold(string(line[col+1:end]), "RANDOM") {
				out = append(out, observe.Observation{Kind: observe.KindCall, Lang: f.Lang, File: f.Path, Line: i + 1, Col: col + 1, Symbol: "cmd.RANDOM", Raw: observe.ClipRaw(string(line))})
			}
			col = end
		}
		out = append(out, readBatchCommands(f, i+1, line)...)
	}
	observe.Sort(out)
	return out, nil
}

type batchToken struct {
	text     string
	col      int
	variable bool
}

func readBatchCommands(f observe.File, lineNo int, line []byte) []observe.Observation {
	var out []observe.Observation
	raw := observe.ClipRaw(string(line))
	for _, cmd := range splitBatchCommands(line) {
		idx := 0
		for idx < len(cmd) {
			t := strings.TrimPrefix(cmd[idx].text, "@")
			if strings.EqualFold(t, "call") {
				idx++
				continue
			}
			break
		}
		if idx >= len(cmd) {
			continue
		}
		head := strings.TrimPrefix(cmd[idx].text, "@")
		prog := normalizeBatchProg(head)
		if prog == "" || prog == "set" || prog == "echo" {
			continue
		}
		o := f.New(observe.KindCall, lineNo, cmd[idx].col)
		o.Symbol = prog
		o.Raw = raw
		for _, tok := range cmd[idx+1:] {
			if tok.variable {
				o.Args = append(o.Args, observe.Arg{Kind: observe.ArgIdentifier, Value: tok.text})
			} else {
				o.Args = append(o.Args, observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: tok.text})
			}
		}
		out = append(out, o)
	}
	return out
}

func normalizeBatchProg(s string) string {
	if s == "" || strings.ContainsAny(s, "%!=()") {
		return ""
	}
	if i := strings.LastIndexAny(s, `\/`); i >= 0 {
		s = s[i+1:]
	}
	s = strings.ToLower(s)
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		s = strings.TrimSuffix(s, ext)
	}
	return s
}

func splitBatchCommands(line []byte) [][]batchToken {
	var cmds [][]batchToken
	var cur []batchToken
	var b []byte
	var tokCol int
	var hasVar, quoted, started bool

	flushTok := func() {
		if started {
			cur = append(cur, batchToken{text: observe.Sanitize(string(b)), col: tokCol, variable: hasVar})
		}
		b, started, hasVar = b[:0], false, false
	}
	flushCmd := func() {
		flushTok()
		if len(cur) > 0 {
			cmds = append(cmds, cur)
			cur = nil
		}
	}
	add := func(c byte, col int) {
		if !started {
			started, tokCol = true, col
		}
		b = append(b, c)
	}

	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			if !started {
				started, tokCol = true, i+1
			}
			quoted = !quoted
			continue
		}
		if !quoted {
			if c == '^' && i+1 < len(line) {
				i++
				add(line[i], i)
				continue
			}
			switch c {
			case ' ', '\t':
				flushTok()
				continue
			case '&', '|', '(', ')':
				flushCmd()
				continue
			case '>', '<':
				flushCmd()
				return cmds
			}
		}
		if c == '%' {
			if i+1 < len(line) && line[i+1] == '%' {
				add('%', i+1)
				i++
				continue
			}
			hasVar = true
		} else if c == '!' && bytes.IndexByte(line[i+1:], '!') >= 0 {
			hasVar = true
		}
		add(c, i+1)
	}
	flushCmd()
	return cmds
}
