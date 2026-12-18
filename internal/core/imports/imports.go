// Package imports holds the one rule for the name an import observation
// binds in its file, driven by each language's facts in package lang.
package imports

import (
	"strconv"
	"strings"

	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
)

var wildcardSuffixes = []string{".*", "::*"}

// RulesFor returns the import-name rules for lang from the language table.
func RulesFor(lang string) Rules {
	facts := langpkg.ImportFacts(lang)
	r := Rules{
		Separators: "/.:",
		Stars:      wildcardSuffixes,
		DeclValue:  facts.DeclValue,
	}
	if facts.MajorSuffix {
		r.Major = MajorAtoi
	}
	return r
}

// Major says how a trailing major-version element such as "v2" is treated.
type Major int

const (
	// MajorOff keeps the last element as it is.
	MajorOff Major = iota
	// MajorAtoi drops a last element "v<number>" (strconv.Atoi accepts it)
	// when the path has more than one element and contains "/".
	MajorAtoi
	// MajorDigits is MajorAtoi with the number written as digits only.
	MajorDigits
)

// Rules is how one consumer reads an import.
type Rules struct {
	// Separators are the characters that split an imported path into elements.
	Separators string
	// Stars are the suffixes of a wildcard import that are removed first, in order.
	Stars []string
	// Major is the treatment of a version element at the end of a path.
	Major Major
	// DeclValue, when not empty, is the Value of an observation that declares
	// a module instead of importing a name (Rust "mod"); it binds nothing.
	DeclValue string
}

// LocalName is the name an import observation binds in its file: the alias
// when there is one, else the last element of the path, without a major
// version element as the rules say. "" means nothing is bound.
func LocalName(imp observe.Observation, r Rules) string {
	if r.DeclValue != "" && imp.Value == r.DeclValue {
		return ""
	}
	if imp.Value != "" && imp.Value != "_" && imp.Value != "." {
		return imp.Value
	}
	sym := imp.Symbol
	for _, star := range r.Stars {
		sym = strings.TrimSuffix(sym, star)
	}
	elems := strings.FieldsFunc(sym, func(c rune) bool { return strings.ContainsRune(r.Separators, c) })
	if len(elems) == 0 {
		return ""
	}
	last := elems[len(elems)-1]
	if len(elems) > 1 && strings.Contains(sym, "/") && isMajor(last, r.Major) {
		last = elems[len(elems)-2]
	}
	return last
}

func isMajor(s string, m Major) bool {
	switch m {
	case MajorAtoi:
		if len(s) < 2 || s[0] != 'v' {
			return false
		}
		_, err := strconv.Atoi(s[1:])
		return err == nil
	case MajorDigits:
		return len(s) > 1 && s[0] == 'v' && strings.Trim(s[1:], "0123456789") == ""
	}
	return false
}
