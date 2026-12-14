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
	}
	observe.Sort(out)
	return out, nil
}
