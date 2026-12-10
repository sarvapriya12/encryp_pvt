package core_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/c"
	"encrypinv/internal/core/walk"
)

func creaderFuzz(f *testing.F, lang string, rd observe.Reader) {
	for _, b := range [][]byte{nil, []byte("\xef\xbb\xbf"), []byte("x();\r\ny('a');\r z();"), []byte("// x();\n/* y(); */\nz();"), []byte{0, 0xff, '\n', '\'', '"', '('}} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		obs, err := observe.Checked(rd).Read(ctx, observe.File{Path: "src/input", Lang: lang, Content: b})
		if err != nil {
			t.Fatal(err)
		}
		maxLine := walk.NewLineIndex(b).Count()
		seen := map[string]bool{}
		for _, o := range obs {
			if o.Line < 1 || o.Line > maxLine {
				t.Fatalf("line %d outside 1..%d: %+v", o.Line, maxLine, o)
			}
			key := string(o.Kind) + ":" + strconv.Itoa(o.Line) + ":" + strconv.Itoa(o.Col) + ":" + o.Symbol
			if seen[key] {
				t.Fatalf("duplicate observation %s", key)
			}
			seen[key] = true
		}
	})
}

func FuzzCreader(f *testing.F) { creaderFuzz(f, "c", c.Reader{}) }
