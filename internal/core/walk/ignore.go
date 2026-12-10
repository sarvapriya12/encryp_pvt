package walk

import (
	"bytes"
	"strings"
)

// Matcher implements gitignore semantics in pure Go. It is used when git is
// not available (or the root is not a git work tree) and for the
// .encrypinvignore files, which use the same syntax.
//
// Semantics follow gitignore(5) and git's wildmatch:
//   - later rules win; a rule from a deeper directory beats one from a shallower
//     directory (callers Add shallow directories first);
//   - "!" negates, a trailing "/" restricts a rule to directories, a rule with a
//     slash at the start or in the middle is anchored to the directory of its
//     ignore file, other rules match the base name at any depth;
//   - "*" and "?" never match "/", "[...]" classes (ranges, "!" or "^", POSIX
//     [:alpha:] names) work, "\" escapes, "**" matches across directories;
//   - a path below an ignored directory is ignored (a file cannot be re-included
//     when its parent directory is excluded);
//   - matching is case sensitive on every OS so output is identical everywhere.
//
// A pattern git would reject (unterminated "[", unknown [:class:], trailing
// backslash) never matches, as in git.
//
// A Matcher is not safe for concurrent mutation; concurrent Ignored calls on a
// Matcher that is no longer modified are safe.
type Matcher struct {
	rules []rule
}

// NewMatcher returns an empty matcher.
func NewMatcher() *Matcher { return &Matcher{} }

type rule struct {
	base     string // directory (slash path, "" for the root) the rule is relative to
	negate   bool
	dirOnly  bool
	anchored bool
	segs     []seg
}

type seg struct {
	double bool // exactly "**"
	toks   []tok
}

// Len reports the number of effective rules.
func (m *Matcher) Len() int { return len(m.rules) }

// mark and reset let a walker add the rules of a directory while it descends
// and drop them when it leaves.
func (m *Matcher) mark() int { return len(m.rules) }
func (m *Matcher) reset(n int) {
	if n < len(m.rules) {
		m.rules = m.rules[:n]
	}
}

// Add parses the content of an ignore file located in directory base (a
// repo-relative slash path, "" for the root) and appends its rules. Call it for
// shallower directories before deeper ones. A UTF-8 BOM, CRLF line ends and
// invalid UTF-8 are tolerated.
func (m *Matcher) Add(base string, data []byte) {
	base = strings.Trim(base, "/")
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if r, ok := parseRule(base, string(line)); ok {
			m.rules = append(m.rules, r)
		}
	}
}

// trimTrailingSpaces removes unescaped trailing spaces ("a\ " keeps the space).
func trimTrailingSpaces(s string) string {
	for len(s) > 0 && s[len(s)-1] == ' ' {
		bs := 0
		for i := len(s) - 2; i >= 0 && s[i] == '\\'; i-- {
			bs++
		}
		if bs%2 == 1 {
			break // the space is escaped
		}
		s = s[:len(s)-1]
	}
	return s
}

func parseRule(base, line string) (rule, bool) {
	if line == "" || line[0] == '#' {
		return rule{}, false
	}
	line = trimTrailingSpaces(line)
	if line == "" {
		return rule{}, false
	}
	r := rule{base: base}
	if line[0] == '!' {
		r.negate = true
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		r.dirOnly = true
		line = line[:len(line)-1]
	}
	if line == "" {
		return rule{}, false
	}
	r.anchored = strings.Contains(line, "/")
	if strings.HasPrefix(line, "/") {
		line = line[1:]
	}
	var parts []string
	if r.anchored {
		parts = strings.Split(line, "/")
	} else {
		parts = []string{line}
	}
	for _, p := range parts {
		if r.anchored && p == "**" {
			r.segs = append(r.segs, seg{double: true})
			continue
		}
		toks, ok := compileSegment(p)
		if !ok {
			return rule{}, false
		}
		r.segs = append(r.segs, seg{toks: toks})
	}
	return r, true
}

// Ignored reports whether the repo-relative slash path rel is ignored. isDir
// says whether it is a directory. A path below an ignored directory is ignored.
func (m *Matcher) Ignored(rel string, isDir bool) bool {
	if len(m.rules) == 0 {
		return false
	}
	rel = strings.Trim(rel, "/")
	if rel == "" || rel == "." {
		return false
	}
	for i := 0; i < len(rel); i++ {
		if rel[i] == '/' && m.matchSelf(rel[:i], true) {
			return true
		}
	}
	return m.matchSelf(rel, isDir)
}

// matchSelf evaluates rel against the rules without looking at its parents.
func (m *Matcher) matchSelf(rel string, isDir bool) bool {
	for i := len(m.rules) - 1; i >= 0; i-- {
		r := &m.rules[i]
		if r.dirOnly && !isDir {
			continue
		}
		sub := rel
		if r.base != "" {
			if len(rel) <= len(r.base) || rel[len(r.base)] != '/' || !strings.HasPrefix(rel, r.base) {
				continue
			}
			sub = rel[len(r.base)+1:]
		}
		if r.matches(sub) {
			return !r.negate
		}
	}
	return false
}

func (r *rule) matches(sub string) bool {
	if !r.anchored {
		name := sub
		if i := strings.LastIndexByte(sub, '/'); i >= 0 {
			name = sub[i+1:]
		}
		return matchTokens(r.segs[0].toks, name)
	}
	return matchSegments(r.segs, strings.Split(sub, "/"))
}

// matchSegments matches pattern segments against path segments; a "**" segment
// consumes zero or more path segments, except a trailing one, which needs at
// least one (it matches what is inside a directory, not the directory).
func matchSegments(pat []seg, path []string) bool {
	n, m := len(pat), len(path)
	// dp[i][j]: pat[i:] matches path[j:]
	dp := make([][]bool, n+1)
	for i := range dp {
		dp[i] = make([]bool, m+1)
	}
	dp[n][m] = true
	for i := n - 1; i >= 0; i-- {
		for j := m; j >= 0; j-- {
			if pat[i].double {
				if i == n-1 {
					dp[i][j] = j < m // trailing "**": at least one segment
					continue
				}
				// zero segments, or consume one and stay on the "**"
				dp[i][j] = dp[i+1][j] || (j < m && dp[i][j+1])
				continue
			}
			dp[i][j] = j < m && matchTokens(pat[i].toks, path[j]) && dp[i+1][j+1]
		}
	}
	return dp[0][0]
}
