package core_test

import (
	"context"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
)

// The bindings of these languages carry their own samples; run every one
// through the reader and matcher. A positive sample must yield its entity and
// a lookalike must yield nothing. Go, Python and Java have fixture manifests
// instead (scan_bindings_test.go), and config samples need a whole file.
func TestBindingSnippetsRun(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	readers := scan.WithReaderData(scan.DefaultReaders(), kb).(observe.Readers)
	langs := map[string]bool{"c": true, "cpp": true, "javascript": true, "typescript": true, "rust": true, "csharp": true, "php": true, "ruby": true}
	found := func(lang, code string) map[string]bool {
		obs, err := readers.Read(context.Background(), observe.File{Path: "sample", Lang: lang, Content: []byte(code)})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, f := range engine.MatchFile(obs, "normal") {
			out[f.Algorithm] = true
			if f.Padding != "" {
				out[f.Padding] = true
			}
			if f.Mode != "" { // a mode entity is reported as algorithm and mode
				out[f.Algorithm+"-"+f.Mode] = true
			}
		}
		return out
	}
	for _, b := range kb.Bindings() {
		if !langs[b.Language] {
			continue
		}
		for _, s := range b.Tests.Positive {
			want := s.Expect
			if got := found(b.Language, s.Code); !got[want] {
				t.Errorf("%s: %q gave %v, want %s", b.ID, s.Code, got, s.Expect)
			}
		}
		for _, s := range b.Tests.Negative {
			if got := found(b.Language, s.Code); len(got) > 0 {
				t.Errorf("%s: lookalike %q gave %v", b.ID, s.Code, got)
			}
		}
	}
}
