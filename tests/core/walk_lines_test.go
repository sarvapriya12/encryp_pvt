package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/walk"
)

func TestWalkLineIndex(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		in    string
		count int
		lines []string
	}{
		{"empty", "", 0, nil},
		{"one no newline", "abc", 1, []string{"abc"}},
		{"trailing newline is not a line", "abc\n", 1, []string{"abc"}},
		{"two lines", "a\nb", 2, []string{"a", "b"}},
		{"blank line", "a\n\nb\n", 3, []string{"a", "", "b"}},
		{"crlf", "a\r\nb\r\n", 2, []string{"a", "b"}},
		{"lone cr", "a\rb\r", 2, []string{"a", "b"}},
		{"mixed", "a\r\nb\rc\nd", 4, []string{"a", "b", "c", "d"}},
		{"only newline", "\n", 1, []string{""}},
		{"two newlines", "\n\n", 2, []string{"", ""}},
		{"cr then lf is one break", "\r\n", 1, []string{""}},
		{"bom", "\xef\xbb\xbfa\nb", 2, []string{"a", "b"}},
		{"bom only", "\xef\xbb\xbf", 0, nil},
		{"invalid utf8", "\xff\xfe\nok\n", 2, []string{"\xff\xfe", "ok"}},
		{"nul bytes", "a\x00b\nc", 2, []string{"a\x00b", "c"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			li := walk.NewLineIndex([]byte(c.in))
			if li.Count() != c.count {
				t.Fatalf("Count = %d, want %d", li.Count(), c.count)
			}
			got := walk.SplitLines([]byte(c.in))
			if len(got) != len(c.lines) {
				t.Fatalf("SplitLines gave %d lines, want %d", len(got), len(c.lines))
			}
			for i, want := range c.lines {
				if string(got[i]) != want || string(li.Text(i+1)) != want {
					t.Errorf("line %d = %q / %q, want %q", i+1, got[i], li.Text(i+1), want)
				}
			}
			if li.Text(0) != nil || li.Text(c.count+1) != nil {
				t.Error("out-of-range Text should be nil")
			}
		})
	}
}

func TestWalkLineOffsets(t *testing.T) {
	t.Parallel()
	in := "ab\r\ncd\ref\n"
	// offsets: a0 b1 \r2 \n3 c4 d5 \r6 e7 f8 \n9
	li := walk.NewLineIndex([]byte(in))
	want := map[int]int{0: 1, 1: 1, 2: 1, 3: 1, 4: 2, 5: 2, 6: 2, 7: 3, 8: 3, 9: 3, 100: 3}
	for off, line := range want {
		if got := li.Line(off); got != line {
			t.Errorf("Line(%d) = %d, want %d", off, got, line)
		}
	}
	if l, c := li.Position(5); l != 2 || c != 2 {
		t.Errorf("Position(5) = %d:%d", l, c)
	}
	if li.Start(3) != 7 || li.Start(4) != -1 {
		t.Errorf("Start = %d, %d", li.Start(3), li.Start(4))
	}
	// With a BOM, offsets still index the original bytes and line 1 starts after it.
	b := walk.NewLineIndex([]byte("\xef\xbb\xbfx\ny"))
	if b.Line(0) != 1 || b.Line(3) != 1 || b.Line(5) != 2 {
		t.Errorf("BOM lines: %d %d %d", b.Line(0), b.Line(3), b.Line(5))
	}
	if l, c := b.Position(3); l != 1 || c != 1 {
		t.Errorf("BOM Position(3) = %d:%d", l, c)
	}
	e := walk.NewLineIndex(nil)
	if e.Line(5) != 1 {
		t.Error("empty file reports line 1")
	}
}

func TestWalkLineIndexConsistentWithSplit(t *testing.T) {
	t.Parallel()
	in := strings.Repeat("line\r\nnext\rlast\n", 50) + "tail"
	li := walk.NewLineIndex([]byte(in))
	lines := walk.SplitLines([]byte(in))
	for n := 1; n <= li.Count(); n++ {
		start := li.Start(n)
		if got := li.Line(start); got != n {
			t.Fatalf("Line(Start(%d)) = %d", n, got)
		}
		if string(lines[n-1]) != string(li.Text(n)) {
			t.Fatalf("line %d differs", n)
		}
	}
}

func TestWalkStripBOM(t *testing.T) {
	t.Parallel()
	rest, had := walk.StripBOM([]byte("\xef\xbb\xbfhi"))
	if !had || string(rest) != "hi" {
		t.Fatal(string(rest), had)
	}
	rest, had = walk.StripBOM([]byte("hi"))
	if had || string(rest) != "hi" {
		t.Fatal(string(rest), had)
	}
}
