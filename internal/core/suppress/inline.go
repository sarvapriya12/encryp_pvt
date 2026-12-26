package suppress

import (
	"fmt"
	"strings"

	"encrypinv/internal/core/finding"
)

// directive is one parsed "encrypp-inv:ignore" comment.
type directive struct {
	line    int // 1-based
	rules   []string
	reason  string
	ownLine bool // the comment is alone on its line, so it covers the next line too
}

// commentLeaders are the strings that open a comment in the languages the
// scanner reads and in the config formats. A directive counts only when one of
// them stands in front of it on its line, so the text inside a string
// literal or a docstring-less code line is not taken as a directive.
var commentLeaders = []string{"//", "/*", "*", "#", "--", ";", "<!--", "%"}

// parseDirectives finds the directives of a file. A directive without a rule
// or without a reason is not applied and is reported as a warning.
func parseDirectives(file string, lines []string) ([]directive, []string) {
	var out []directive
	var warnings []string
	for i, line := range lines {
		at := strings.Index(line, DirectivePrefix)
		if at < 0 {
			continue
		}
		before := strings.TrimRight(line[:at], " \t")
		leader := ""
		for _, l := range commentLeaders {
			if strings.HasSuffix(before, l) {
				leader = l
				break
			}
		}
		if leader == "" {
			continue // not in a comment
		}
		rest := line[at+len(DirectivePrefix):]
		if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
			continue // another word that merely starts with the prefix (ignore-file, ignored)
		}
		head, reason, hasReason := strings.Cut(rest, "--")
		reason = strings.TrimSpace(trimCloser(reason))
		rules := splitRules(head)
		switch {
		case len(rules) == 0:
			warnings = append(warnings, fmt.Sprintf("%s:%d: encrypp-inv:ignore names no rule; not applied", file, i+1))
			continue
		case !hasReason || reason == "":
			warnings = append(warnings, fmt.Sprintf("%s:%d: encrypp-inv:ignore %s has no reason (%s); not applied", file, i+1, strings.Join(rules, ","), ErrNoReason.Error()))
			continue
		}
		own := strings.TrimSpace(before) == strings.TrimSpace(leader) || strings.Trim(strings.TrimSpace(before), "/*#-;<!%") == ""
		out = append(out, directive{line: i + 1, rules: rules, reason: reason, ownLine: own})
	}
	return out, warnings
}

// trimCloser drops the end of a block comment after the reason.
func trimCloser(s string) string {
	s = strings.TrimSpace(s)
	for _, c := range []string{"*/", "-->"} {
		s = strings.TrimSpace(strings.TrimSuffix(s, c))
	}
	return s
}

func splitRules(head string) []string {
	head = strings.TrimSpace(trimCloser(head))
	var out []string
	for _, f := range strings.FieldsFunc(head, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// matchDirective finds the directive that covers a finding: on the finding's
// line, or alone on the line above.
func matchDirective(dirs []directive, f finding.Finding) (directive, bool) {
	for _, d := range dirs {
		if d.line != f.Line && !(d.ownLine && d.line == f.Line-1) {
			continue
		}
		for _, r := range d.rules {
			if RuleMatch(r, f.Rule) {
				return d, true
			}
		}
	}
	return directive{}, false
}
