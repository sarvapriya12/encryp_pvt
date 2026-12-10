package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/walk"
)

type walkIgnoreCase struct {
	name     string
	patterns string
	base     string // directory of the ignore file
	path     string
	isDir    bool
	want     bool
}

func walkIgnoreCases() []walkIgnoreCase {
	return []walkIgnoreCase{
		// plain names match at any depth, files and directories
		{"name file", "foo", "", "foo", false, true},
		{"name nested", "foo", "", "a/b/foo", false, true},
		{"name dir", "foo", "", "foo", true, true},
		{"name not substring", "foo", "", "foobar", false, false},
		{"name not prefix dir", "foo", "", "foo.txt", false, false},
		// directory-only
		{"dirslash on dir", "build/", "", "build", true, true},
		{"dirslash on file", "build/", "", "build", false, false},
		{"dirslash nested dir", "build/", "", "x/build", true, true},
		{"dirslash content", "build/", "", "build/out.o", false, true},
		{"dirslash content deep", "build/", "", "x/build/y/out.o", false, true},
		// anchoring
		{"leading slash root", "/foo", "", "foo", false, true},
		{"leading slash nested no", "/foo", "", "a/foo", false, false},
		{"middle slash anchored", "a/b", "", "a/b", false, true},
		{"middle slash not nested", "a/b", "", "x/a/b", false, false},
		{"middle slash dir content", "a/b", "", "a/b/c", false, true},
		{"anchored to base", "/foo", "sub", "sub/foo", false, true},
		{"anchored to base not root", "/foo", "sub", "foo", false, false},
		{"base scope", "foo", "sub", "other/foo", false, false},
		{"base scope deep", "foo", "sub", "sub/x/foo", false, true},
		// wildcards
		{"star ext", "*.log", "", "a/b/x.log", false, true},
		{"star ext no", "*.log", "", "x.logs", false, false},
		{"star does not cross slash", "a/*.txt", "", "a/b/c.txt", false, false},
		{"star one level", "a/*.txt", "", "a/c.txt", false, true},
		{"question", "f?o", "", "fao", false, true},
		{"question not slash", "a?b", "", "a/b", false, false},
		{"question needs char", "f?o", "", "fo", false, false},
		{"star empty", "a*b", "", "ab", false, true},
		{"star mid", "a*b*c", "", "aXXbYYc", false, true},
		{"star backtrack", "*a*a*b", "", "aaaab", false, true},
		{"star backtrack no", "*a*a*b", "", "aaaac", false, false},
		// classes
		{"class", "[abc].txt", "", "b.txt", false, true},
		{"class no", "[abc].txt", "", "d.txt", false, false},
		{"class range", "f[0-9]", "", "f5", false, true},
		{"class range no", "f[0-9]", "", "fa", false, false},
		{"class negate bang", "f[!0-9]", "", "fa", false, true},
		{"class negate caret", "f[^0-9]", "", "f5", false, false},
		{"class posix", "[[:digit:]]x", "", "7x", false, true},
		{"class posix no", "[[:digit:]]x", "", "ax", false, false},
		{"class posix upper", "[[:upper:]]x", "", "Ax", false, true},
		{"class bracket first", "[]a]", "", "]", false, true},
		{"unterminated class never matches", "[abc", "", "[abc", false, false},
		{"unknown posix class never matches", "[[:bogus:]]", "", "a", false, false},
		// double star
		{"leading doublestar", "**/foo", "", "foo", false, true},
		{"leading doublestar deep", "**/foo", "", "a/b/foo", false, true},
		{"leading doublestar no", "**/foo", "", "a/b/foobar", false, false},
		{"trailing doublestar inside", "abc/**", "", "abc/x", false, true},
		{"trailing doublestar deep", "abc/**", "", "abc/x/y", false, true},
		{"trailing doublestar not dir itself", "abc/**", "", "abc", true, false},
		{"middle doublestar zero", "a/**/b", "", "a/b", false, true},
		{"middle doublestar one", "a/**/b", "", "a/x/b", false, true},
		{"middle doublestar many", "a/**/b", "", "a/x/y/z/b", false, true},
		{"middle doublestar no", "a/**/b", "", "a/x/c", false, false},
		{"doublestar alone", "**", "", "anything/at/all", false, true},
		{"doublestar in name is star", "a**b", "", "aXb", false, true},
		{"doublestar in name no slash", "a**b", "", "a/b", false, false},
		// negation and order
		{"negate file", "*.log\n!keep.log", "", "keep.log", false, false},
		{"negate other still ignored", "*.log\n!keep.log", "", "drop.log", false, true},
		{"later wins", "!a.log\n*.log", "", "a.log", false, true},
		{"negate dir content cannot reinclude", "build/\n!build/keep.txt", "", "build/keep.txt", false, true},
		{"negate when parent not excluded", "build/*\n!build/keep.txt", "", "build/keep.txt", false, false},
		{"negate when parent not excluded other", "build/*\n!build/keep.txt", "", "build/x.txt", false, true},
		{"negate dir", "/*\n!/src", "", "src", true, false},
		{"negate dir content", "/*\n!/src", "", "src/a.go", false, false},
		{"negate dir others", "/*\n!/src", "", "docs", true, true},
		// escapes, comments, blanks, spaces
		{"comment", "#foo", "", "#foo", false, false},
		{"escaped hash", "\\#foo", "", "#foo", false, true},
		{"escaped bang", "\\!foo", "", "!foo", false, true},
		{"escaped star", "a\\*b", "", "a*b", false, true},
		{"escaped star no wildcard", "a\\*b", "", "aXb", false, false},
		{"trailing spaces ignored", "foo   ", "", "foo", false, true},
		{"trailing escaped space kept", "foo\\ ", "", "foo ", false, true},
		{"trailing escaped space needs space", "foo\\ ", "", "foo", false, false},
		{"blank lines", "\n\n  \nfoo\n", "", "foo", false, true},
		{"trailing backslash never matches", "foo\\", "", "foo\\", false, false},
		// line endings and BOM
		{"crlf", "foo\r\nbar\r\n", "", "foo", false, true},
		{"crlf second", "foo\r\nbar\r\n", "", "bar", false, true},
		{"lone cr is not a line break", "foo\rbar", "", "foo", false, false},
		{"bom", "\xef\xbb\xbffoo", "", "foo", false, true},
		{"no final newline", "foo", "", "foo", false, true},
		// case sensitivity is fixed on every OS
		{"case sensitive", "Foo", "", "foo", false, false},
		// non-UTF-8 names
		{"invalid utf8", "\xff\xfe*", "", "\xff\xfex", false, true},
	}
}

func TestWalkIgnoreTable(t *testing.T) {
	t.Parallel()
	for _, c := range walkIgnoreCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			m := walk.NewMatcher()
			m.Add(c.base, []byte(c.patterns))
			if got := m.Ignored(c.path, c.isDir); got != c.want {
				t.Fatalf("patterns %q base %q path %q dir=%v: got %v, want %v", c.patterns, c.base, c.path, c.isDir, got, c.want)
			}
		})
	}
}

func TestWalkIgnoreNestedFilesDeeperWins(t *testing.T) {
	t.Parallel()
	m := walk.NewMatcher()
	m.Add("", []byte("*.tmp\n"))
	m.Add("keep", []byte("!*.tmp\n"))
	m.Add("keep/deeper", []byte("*.tmp\n"))
	cases := map[string]bool{
		"a.tmp":                true,
		"x/a.tmp":              true,
		"keep/a.tmp":           false,
		"keep/x/a.tmp":         false,
		"keep/deeper/a.tmp":    true,
		"keep/deeper/x/a.tmp":  true,
		"keeper/a.tmp":         true,
		"keep/deeper/a.go":     false,
		"keep/deeper2/a.tmp":   false,
		"other/keep/a.tmp":     true,
		"other/keep/deeper/ok": false,
	}
	for p, want := range cases {
		if got := m.Ignored(p, false); got != want {
			t.Errorf("Ignored(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestWalkIgnoreEmptyAndEdgePaths(t *testing.T) {
	t.Parallel()
	m := walk.NewMatcher()
	m.Add("", []byte("*\n"))
	for _, p := range []string{"", ".", "/"} {
		if m.Ignored(p, true) {
			t.Errorf("Ignored(%q) = true; the root itself is never ignored", p)
		}
	}
	if !m.Ignored("./a", false) && !m.Ignored("a", false) {
		t.Error("a should be ignored by *")
	}
	if walk.NewMatcher().Ignored("a/b", false) {
		t.Error("an empty matcher ignores nothing")
	}
}

func TestWalkIgnoreHugePatternsTerminate(t *testing.T) {
	t.Parallel()
	// A classic exponential-backtracking input must stay fast.
	pat := strings.Repeat("a*", 40) + "b"
	m := walk.NewMatcher()
	m.Add("", []byte(pat))
	if m.Ignored(strings.Repeat("a", 200), false) {
		t.Error("unexpected match")
	}
	m2 := walk.NewMatcher()
	m2.Add("", []byte(strings.Repeat("a/**/", 30)+"b"))
	_ = m2.Ignored(strings.Repeat("a/", 60)+"c", false)
}
