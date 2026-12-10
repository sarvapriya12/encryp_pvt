package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/walk"
)

// FuzzIgnore feeds arbitrary ignore-file bytes, base directories and paths to
// the matcher. It must never panic or hang, must be deterministic, must treat
// everything below an ignored directory as ignored, and a final "*" rule must
// ignore every path.
func FuzzIgnore(f *testing.F) {
	for _, c := range walkIgnoreCases() {
		f.Add([]byte(c.patterns), c.base, c.path, c.isDir)
	}
	f.Add([]byte("[[:alpha:]"), "", "a", false)
	f.Add([]byte("[\\"), "", "a", false)
	f.Add([]byte("a/**/**/**/b"), "x", "x/a/q/b", false)
	f.Add([]byte(strings.Repeat("*a", 50)+"b"), "", strings.Repeat("a", 100), false)
	f.Add([]byte("\xef\xbb\xbf!\r\n\r\r\n/"), "../x", "\xff/\x00", true)
	f.Fuzz(func(t *testing.T, patterns []byte, base, path string, isDir bool) {
		m1 := walk.NewMatcher()
		m1.Add(base, patterns)
		m2 := walk.NewMatcher()
		m2.Add(base, patterns)
		got := m1.Ignored(path, isDir)
		if got != m2.Ignored(path, isDir) || got != m1.Ignored(path, isDir) {
			t.Fatalf("not deterministic for %q %q %q", patterns, base, path)
		}
		// A path below an ignored directory is ignored.
		trimmed := strings.Trim(path, "/")
		for i := 0; i < len(trimmed); i++ {
			if trimmed[i] == '/' && m1.Ignored(trimmed[:i], true) && !m1.Ignored(trimmed, isDir) {
				t.Fatalf("%q ignored but %q below it is not (patterns %q base %q)", trimmed[:i], trimmed, patterns, base)
			}
		}
		// A catch-all with an empty base ignores every real path.
		all := walk.NewMatcher()
		all.Add("", append(append([]byte{}, patterns...), []byte("\n*\n")...))
		if trimmed != "" && trimmed != "." && !all.Ignored(path, isDir) {
			t.Fatalf("catch-all did not ignore %q (patterns %q)", path, patterns)
		}
		if trimmed == "" || trimmed == "." {
			if got {
				t.Fatalf("the root itself must never be ignored: %q", path)
			}
		}
	})
}

// FuzzWalkLines checks the line helpers on arbitrary bytes: no panic, line
// numbers are 1-based and consistent with SplitLines, offsets map back.
func FuzzWalkLines(f *testing.F) {
	for _, s := range []string{"", "a\r\nb\rc\n", "\xef\xbb\xbfx", "\xff\xfe\r", "\n\n\r\n"} {
		f.Add([]byte(s), 0)
	}
	f.Fuzz(func(t *testing.T, content []byte, off int) {
		li := walk.NewLineIndex(content)
		lines := walk.SplitLines(content)
		if len(lines) != li.Count() {
			t.Fatalf("count %d vs %d", len(lines), li.Count())
		}
		for n := 1; n <= li.Count(); n++ {
			if li.Line(li.Start(n)) != n {
				t.Fatalf("Line(Start(%d)) = %d", n, li.Line(li.Start(n)))
			}
		}
		if l := li.Line(off); l < 1 || (li.Count() > 0 && l > li.Count()) {
			t.Fatalf("Line(%d) = %d of %d", off, l, li.Count())
		}
		li.Position(off)
		walk.Classify("a/b.h", content)
		walk.Classify("noext", content)
	})
}
