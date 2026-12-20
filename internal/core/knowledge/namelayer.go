package knowledge

import (
	"fmt"
	"strings"

	"encrypinv/internal/core/readerdata"
)

// percentTop is the top of the 0..100 scale of min_coverage_percent.
const percentTop = 100

// proseWordsFloor is the fewest words that can make a sentence.
const proseWordsFloor = 2

type nameLayerFile struct {
	SchemaVersion int      `json:"schema_version"`
	Docs          string   `json:"docs"`
	Sources       []Source `json:"sources"`
	Verify        bool     `json:"verify"`
	readerdata.NameLayer
}

func (kb *KB) addNameLayer(f nameLayerFile) error {
	if kb.nameLayer.MaxWords != 0 {
		return fmt.Errorf("namelayer.json: duplicate configuration")
	}
	if f.Docs == "" {
		return fmt.Errorf("namelayer.json: docs required")
	}
	if len(f.Sources) == 0 && !f.Verify {
		return fmt.Errorf("namelayer.json: sources or verify required")
	}
	if len(f.Sources) > 0 {
		_, errs := checkSources("namelayer.json", f.Sources)
		if len(errs) > 0 {
			return fmt.Errorf("namelayer.json: %v", errs)
		}
	}
	if f.MinLengthWithoutDigit < 1 || f.MaxWords < 1 || f.MaxMentionsPerEntityPerFile < 1 {
		return fmt.Errorf("namelayer.json: limits must be positive")
	}
	for _, s := range f.StopWords {
		if s == "" || s != strings.ToLower(s) {
			return fmt.Errorf("namelayer.json: stop words must be lowercase and nonempty")
		}
	}
	for _, s := range f.SkipEntityTypes {
		if !EntityTypes[s] {
			return fmt.Errorf("namelayer.json: unknown entity type %q", s)
		}
	}
	for _, s := range f.ChecksumSuffixes {
		if s == "" || s != strings.ToLower(s) {
			return fmt.Errorf("namelayer.json: invalid checksum suffix")
		}
	}
	for _, s := range f.IgnorableWords {
		if s == "" || s != strings.ToLower(s) {
			return fmt.Errorf("namelayer.json: invalid ignorable word")
		}
	}
	for id, prefixes := range f.LineComments {
		if id == "" || len(prefixes) == 0 {
			return fmt.Errorf("namelayer.json: line_comments needs a language and prefixes")
		}
		for _, p := range prefixes {
			if p == "" {
				return fmt.Errorf("namelayer.json: empty comment prefix for %s", id)
			}
		}
	}
	if f.MaxTokenWords < 1 || f.ShortNameMaxLength < 0 || f.MinLetterWordInRun < 0 {
		return fmt.Errorf("namelayer.json: max_token_words must be positive and short_name_max_length not negative")
	}
	if f.ProseMinWords < proseWordsFloor || f.MinCoveragePercent < 0 || f.MinCoveragePercent > percentTop {
		return fmt.Errorf("namelayer.json: prose_min_words must be at least two and min_coverage_percent within 0..100")
	}
	for _, w := range append(append(append([]string{}, f.WeakWords...), f.NeutralWords...), f.WeakDirectivePrefixes...) {
		if w == "" || w != strings.ToLower(w) {
			return fmt.Errorf("namelayer.json: weak words and prefixes must be lowercase and nonempty")
		}
	}
	kb.nameLayer = f.NameLayer
	return nil
}

// NameLayer returns the validated data rules for component name matching.
func (kb *KB) NameLayer() readerdata.NameLayer { return kb.nameLayer }

// NameLayerNames indexes whole KB names by their letter-and-digit spelling.
// Collisions are retained so the matcher can report ambiguity.
func (kb *KB) NameLayerNames() map[string][]string {
	out := make(map[string][]string)
	for name, id := range kb.byName {
		var b strings.Builder
		for _, r := range name {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
			}
		}
		key := b.String()
		if key == "" {
			continue
		}
		seen := false
		for _, prior := range out[key] {
			if prior == id {
				seen = true
				break
			}
		}
		if !seen {
			out[key] = append(out[key], id)
		}
	}
	return out
}
