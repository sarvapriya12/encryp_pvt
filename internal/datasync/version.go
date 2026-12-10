package datasync

import (
	"fmt"
	"strconv"
	"strings"
)

// Data versions are dotted non-negative integers such as 2026.12.1. They are
// compared component by component, a missing trailing component counting as 0
// (2026.12 equals 2026.12.0). The syntax is deliberately narrow: the version
// becomes a directory name in the cache, so only digits and dots may pass.
const (
	maxVersionParts = 4
	maxVersionDigit = 9 // digits per component, so a component always fits an int
)

// Version is a parsed data version or tool version.
type Version []int

// ParseVersion parses a strict dotted-integer version.
func ParseVersion(s string) (Version, error) {
	if s == "" {
		return nil, fmt.Errorf("empty version")
	}
	parts := strings.Split(s, ".")
	if len(parts) > maxVersionParts {
		return nil, fmt.Errorf("version %q has more than %d components", s, maxVersionParts)
	}
	v := make(Version, len(parts))
	for i, p := range parts {
		if p == "" || len(p) > maxVersionDigit {
			return nil, fmt.Errorf("version %q: component %d is empty or too long", s, i+1)
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return nil, fmt.Errorf("version %q: component %d is not a number", s, i+1)
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("version %q: %w", s, err)
		}
		v[i] = n
	}
	return v, nil
}

// ParseToolVersion is lenient: it accepts "v0.3.1", "0.3.1-rc1" and
// "0.3.1+meta" and reports ok=false for anything else ("dev", empty). A tool
// whose version cannot be read (a development build) is not held back by
// min_tool_version.
func ParseToolVersion(s string) (Version, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "v"))
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	v, err := ParseVersion(s)
	if err != nil {
		return nil, false
	}
	return v, true
}

// Compare returns -1, 0 or 1.
func (v Version) Compare(o Version) int {
	n := len(v)
	if len(o) > n {
		n = len(o)
	}
	for i := 0; i < n; i++ {
		var a, b int
		if i < len(v) {
			a = v[i]
		}
		if i < len(o) {
			b = o[i]
		}
		switch {
		case a < b:
			return -1
		case a > b:
			return 1
		}
	}
	return 0
}

// CompareVersions compares two version strings. Both must parse.
func CompareVersions(a, b string) (int, error) {
	va, err := ParseVersion(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseVersion(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}
