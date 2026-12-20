// Package readerdata holds plain, knowledge-sourced lookup tables and rules
// passed into readers so readers themselves carry no algorithm names.
package readerdata

import "strings"

// Shell holds the OpenSSL flag, cipher, and protocol tables plus per-command
// value-taking option lists used by the shell reader.
type Shell struct {
	Digests        []string
	Ciphers        []string
	CipherPrefixes []string
	Protocols      map[string]string
	CommandOptions map[string]map[string]bool
}

// ListRule classifies a configuration key as holding a list of algorithm names
// of Kind when any clause in Any matches the lower-cased words of the key.
type ListRule struct {
	Kind string
	Any  [][]string
}

// Data bundles the knowledge-sourced data consumed by readers.
type Data struct {
	Shell     Shell
	Lists     []ListRule
	NameLayer NameLayer
	// References maps a language to its reference symbols, each with the
	// library its binding belongs to.
	References map[string]map[string]string
}

// NameLayer holds data controlled safety limits for component name matching.
type NameLayer struct {
	StopWords                   []string            `json:"stop_words"`
	MinLengthWithoutDigit       int                 `json:"min_length_without_digit"`
	SkipEntityTypes             []string            `json:"skip_entity_types"`
	ChecksumSuffixes            []string            `json:"checksum_suffixes"`
	IgnorableWords              []string            `json:"ignorable_words"`
	MaxTokenWords               int                 `json:"max_token_words"`
	WeakDirectivePrefixes       []string            `json:"weak_directive_prefixes"`
	WeakWords                   []string            `json:"weak_words"`
	NeutralWords                []string            `json:"neutral_words"`
	ProseMinWords               int                 `json:"prose_min_words"`
	MinCoveragePercent          int                 `json:"min_coverage_percent"`
	ShortNameMaxLength          int                 `json:"short_name_max_length"`
	MinLetterWordInRun          int                 `json:"min_letter_word_in_run"`
	LineComments                map[string][]string `json:"line_comments"`
	MaxWords                    int                 `json:"max_words"`
	MaxMentionsPerEntityPerFile int                 `json:"max_mentions_per_entity_per_file"`
}

// IsReference reports whether symbol is a knowledge-listed reference binding
// for lang (for example "crypto.SHA256" in Go or "ml_kem::MlKem768" in Rust).
func (d Data) IsReference(lang, symbol string) bool {
	_, ok := d.References[lang][symbol]
	return ok
}

// IsDigest reports whether s is a known digest command or flag name.
func (d Data) IsDigest(s string) bool {
	for _, name := range d.Shell.Digests {
		if name == s {
			return true
		}
	}
	return false
}

// IsCipher reports whether s names a cipher (exact name first, then prefix).
func (d Data) IsCipher(s string) bool {
	for _, name := range d.Shell.Ciphers {
		if name == s {
			return true
		}
	}
	for _, p := range d.Shell.CipherPrefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// Protocol maps a protocol flag (such as "-tls1_2") to its canonical name.
func (d Data) Protocol(flag string) (string, bool) {
	p, ok := d.Shell.Protocols[flag]
	return p, ok && p != ""
}

// HasOption reports whether opt is a configured value-taking option for cmd.
func (d Data) HasOption(cmd, opt string) bool {
	return d.Shell.CommandOptions[cmd][opt]
}

// ListKind returns the list kind for a configuration key by evaluating Lists in order.
func (d Data) ListKind(key string) string {
	if len(d.Lists) == 0 {
		return ""
	}
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(key), func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	}) {
		words[w] = true
	}
	for _, rule := range d.Lists {
		for _, clause := range rule.Any {
			if clauseMatches(words, clause) {
				return rule.Kind
			}
		}
	}
	return ""
}

func clauseMatches(words map[string]bool, clause []string) bool {
	if len(clause) == 0 {
		return false
	}
	for _, term := range clause {
		matched := false
		for _, alt := range strings.Split(term, "|") {
			if words[alt] {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}
