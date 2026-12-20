package scan

import (
	"bytes"
	"sort"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	langpkg "encrypinv/internal/core/lang"
	"encrypinv/internal/core/lexmask"
	"encrypinv/internal/core/readerdata"
)

type nameMatcher struct {
	rules readerdata.NameLayer
	names map[string][]string
	stop  map[string]bool
	skip  map[string]bool
	skipw map[string]bool
}

func newNameMatcher(kb *knowledge.KB) *nameMatcher {
	if kb == nil || kb.NameLayer().MaxWords == 0 {
		return nil
	}
	r := kb.NameLayer()
	m := &nameMatcher{rules: r, names: kb.NameLayerNames(), stop: map[string]bool{}, skip: map[string]bool{}, skipw: map[string]bool{}}
	for _, s := range r.StopWords {
		m.stop[s] = true
	}
	for _, s := range r.IgnorableWords {
		m.skipw[s] = true
	}
	for _, s := range r.SkipEntityTypes {
		m.skip[s] = true
	}
	for key, ids := range m.names {
		if m.stop[key] || len(key) < r.MinLengthWithoutDigit && !hasDigit(key) {
			delete(m.names, key)
			continue
		}
		keep := ids[:0]
		for _, id := range ids {
			e, _ := kb.Entity(id)
			if !m.skip[e.Type] {
				keep = append(keep, id)
			}
		}
		if len(keep) == 0 {
			delete(m.names, key)
		} else {
			sort.Strings(keep)
			m.names[key] = keep
		}
	}
	return m
}

func hasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}
func nameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
func upper(c byte) bool         { return c >= 'A' && c <= 'Z' }
func lower(c byte) bool         { return c >= 'a' && c <= 'z' }
func digit(c byte) bool         { return c >= '0' && c <= '9' }
func nameSeparator(c byte) bool { return c == '_' || c == '.' || c == ':' || c == '/' || c == '-' }

// splitNameToken follows the prototype's separator, camel and letter/digit boundaries.
// seps[k] is true when a separator character stood before word k.
func splitNameToken(token string) (words []string, seps []bool) {
	start := -1
	sep := false
	flush := func(end int) {
		if start >= 0 && end > start {
			words = append(words, strings.ToLower(token[start:end]))
			seps = append(seps, sep)
			sep = false
		}
		start = -1
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !nameChar(c) {
			flush(i)
			sep = true
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		p := token[i-1]
		boundary := digit(p) != digit(c) || lower(p) && upper(c) || upper(p) && upper(c) && i+1 < len(token) && lower(token[i+1])
		if boundary {
			flush(i)
			start = i
		}
	}
	flush(len(token))
	return words, seps
}

type nameHit struct {
	words string
	ids   []string
}

func (m *nameMatcher) hits(token string) []nameHit {
	parts, seps := splitNameToken(token)
	if len(parts) > m.rules.MaxTokenWords {
		return nil // a blob (base64, hex, minified code), not a name
	}
	var out []nameHit
	for i := range parts {
		key := ""
		var best nameHit
		if m.skipw[parts[i]] {
			continue
		}
		for j := i; j < len(parts) && j < i+m.rules.MaxWords; j++ {
			if m.skipw[parts[j]] {
				continue
			}
			key += parts[j]
			if len(key) <= m.rules.ShortNameMaxLength && j > i && seps[j] {
				continue // short names must be written in one piece: md5, not col-md-5
			}
			if ids := m.names[key]; len(ids) > 0 {
				best = nameHit{words: strings.Join(parts[i:j+1], " "), ids: ids}
			}
		}
		if len(best.ids) > 0 {
			out = append(out, best)
		}
	}
	compact := strings.Join(parts, "")
	for _, suffix := range m.rules.ChecksumSuffixes {
		if !strings.HasSuffix(compact, suffix) {
			continue
		}
		stem := strings.TrimSuffix(compact, suffix)
		candidates := []string{stem}
		if strings.HasPrefix(stem, "g") {
			candidates = append(candidates, stem[1:])
		}
		for _, c := range candidates {
			if hasDigit(c) && len(m.names[c]) > 0 {
				out = append(out, nameHit{words: c, ids: m.names[c]})
				break
			}
		}
	}
	return out
}

func (m *nameMatcher) find(content []byte, file, ctx string, existing []finding.Finding, ix *Index) ([]finding.Finding, int) {
	occupied := map[int]map[string]bool{}
	// The layer only speaks on lines the engine had nothing to say about.
	taken := map[int]bool{}
	for _, f := range existing {
		taken[f.Line] = true
		if occupied[f.Line] == nil {
			occupied[f.Line] = map[string]bool{}
		}
		if f.Algorithm != "" {
			occupied[f.Line][f.Algorithm] = true
		}
		for _, c := range f.Candidates {
			occupied[f.Line][c.Algorithm] = true
		}
	}
	count := map[string]int{}
	var out []finding.Finding
	capped := 0
	for ln, line := range bytes.Split(content, []byte{'\n'}) {
		lineNo := ln + 1
		if taken[lineNo] {
			continue
		}
		for i := 0; i < len(line); {
			if !nameChar(line[i]) {
				i++
				continue
			}
			start := i
			for i < len(line) && (nameChar(line[i]) || nameSeparator(line[i])) {
				i++
			}
			token := string(line[start:i])
			for _, hit := range m.hits(token) {
				ids := hit.ids
				fresh := true
				for _, id := range ids {
					e, _ := ix.kb.Entity(id)
					alg, _, _ := ix.family(e)
					if occupied[lineNo][alg] || occupied[lineNo][id] {
						fresh = false
						break
					}
				}
				if !fresh {
					continue
				}
				atCap := false
				for _, id := range ids {
					if count[id] >= m.rules.MaxMentionsPerEntityPerFile {
						atCap = true
						break
					}
				}
				if atCap {
					capped++
					continue
				}
				f := finding.Finding{Rule: "mention.name", File: file, Line: lineNo, Col: start + 1, Evidence: "mentioned", Context: contextOf(ctx), Confidence: "low"}
				if len(ids) == 1 {
					e, _ := ix.kb.Entity(ids[0])
					c := comp{ent: e}
					c.algorithm, c.keyBits, c.padding = ix.family(e)
					f = ix.toFinding(c)
					f.Rule, f.File, f.Line, f.Col, f.Evidence, f.Context, f.Confidence = "mention.name", file, lineNo, start+1, "mentioned", contextOf(ctx), "low"
					f.Detail = "name words " + hit.words + " identify " + e.ID
				} else {
					f.Status = finding.StatusAmbiguous
					f.Detail = "name words " + hit.words + " match several entities"
					for _, id := range ids {
						e, _ := ix.kb.Entity(id)
						alg, _, _ := ix.family(e)
						if alg == "" {
							alg = id
						}
						f.Candidates = append(f.Candidates, finding.Candidate{Algorithm: alg})
					}
				}
				out = append(out, f)
				if occupied[lineNo] == nil {
					occupied[lineNo] = map[string]bool{}
				}
				for _, id := range ids {
					e, _ := ix.kb.Entity(id)
					alg, _, _ := ix.family(e)
					occupied[lineNo][alg] = true
					occupied[lineNo][id] = true
					count[id]++
				}
			}
		}
	}
	return out, capped
}

// mask blanks the comments of one file. The language table says how most
// languages write them; the few it does not describe come from the data file.
func (m *nameMatcher) mask(content []byte, language string) []byte {
	spec := langpkg.Get(language).Calls
	if extra := m.rules.LineComments[language]; len(extra) > 0 {
		spec.LineComments, spec.NoSlashComments = extra, true
	}
	return lexmask.Mask(content, language, spec, false)
}
