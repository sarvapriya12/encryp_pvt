// Package component reads JavaScript and TypeScript inside HTML-style script
// elements. It preserves byte positions, so observations point into the
// original Svelte, Vue or HTML file rather than an extracted temporary file.
package component

import (
	"bytes"
	"context"
	"strings"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/ts"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	src := f.Content
	lower := bytes.ToLower(src)
	masked := make([]byte, len(src))
	for i, c := range src {
		if c == '\n' || c == '\r' {
			masked[i] = c
		} else {
			masked[i] = ' '
		}
	}
	for pos := 0; pos < len(src); {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		open := bytes.Index(lower[pos:], []byte("<script"))
		if open < 0 {
			break
		}
		open += pos
		after := open + len("<script")
		if after < len(src) && src[after] != '>' && src[after] != ' ' && src[after] != '\t' && src[after] != '\n' && src[after] != '\r' {
			pos = after
			continue
		}
		// Ignore tags inside HTML comments. A comment's closing delimiter must
		// appear after its opening delimiter and before this tag.
		commentOpen := bytes.LastIndex(lower[:open], []byte("<!--"))
		if commentOpen >= 0 && bytes.LastIndex(lower[:open], []byte("-->")) < commentOpen {
			pos = after
			continue
		}
		endTag := bytes.IndexByte(src[after:], '>')
		if endTag < 0 {
			break
		}
		body := after + endTag + 1
		close := bytes.Index(lower[body:], []byte("</script"))
		if close < 0 {
			break
		}
		close += body
		copy(masked[body:close], src[body:close])
		pos = close + len("</script")
	}
	input := f
	input.Content, input.Lang = masked, "typescript"
	obs, err := ts.New().Read(ctx, input)
	if err != nil {
		return nil, err
	}
	for i := range obs {
		obs[i].Lang = f.Lang
		obs[i].Raw = strings.TrimSpace(obs[i].Raw)
	}
	return obs, nil
}
