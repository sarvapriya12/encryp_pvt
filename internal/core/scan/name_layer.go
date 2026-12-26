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
	weakw map[string]bool
	neutw map[string]bool
	// acronyms holds the short names (no digit, shorter than the minimum): they
	// match only when written in capitals, as RSA or AES, never as rsa or aes.
	acronyms map[string][]string
}

func newNameMatcher(kb *knowledge.KB) *nameMatcher {
	if kb == nil || kb.NameLayer().MaxWords == 0 {
		return nil
	}
	r := kb.NameLayer()
	m := &nameMatcher{rules: r, names: kb.NameLayerNames(), stop: map[string]bool{}, skip: map[string]bool{}, skipw: map[string]bool{}, weakw: map[string]bool{}, neutw: map[string]bool{}, acronyms: map[string][]string{}}
	for _, s := range r.StopWords {
		m.stop[s] = true
	}
	for _, s := range r.NeutralWords {
		m.neutw[s] = true
	}
	for _, s := range r.WeakWords {
		m.weakw[s] = true
	}
	for _, s := range r.IgnorableWords {
		m.skipw[s] = true
	}
	for _, s := range r.SkipEntityTypes {
		m.skip[s] = true
	}
	for key, ids := range m.names {
		if m.stop[key] {
			delete(m.names, key)
			continue
		}
		short := len(key) < r.MinLengthWithoutDigit && !hasDigit(key)
		keep := ids[:0]
		for _, id := range ids {
			e, _ := kb.Entity(id)
			if !m.skip[e.Type] {
				keep = append(keep, id)
			}
		}
		switch {
		case len(keep) == 0:
			delete(m.names, key)
		case short:
			sort.Strings(keep)
			m.acronyms[key] = keep
			delete(m.names, key)
		default:
			sort.Strings(keep)
			m.names[key] = keep
		}
	}
	return m
}

// hexLike reports whether s is a hexadecimal literal or a run of hex digits
// that holds a digit (0x1EC, E485B576, 8CBC): its letters are data, not names.
func hexLike(s string) bool {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(s) < 2 || !hasDigit(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(digit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// hexDump reports whether a line is mostly short hex words (a byte dump).
func hexDump(line []byte) bool {
	words := strings.Fields(string(line))
	if len(words) < hexRunWords {
		return false
	}
	n := 0
	for _, w := range words {
		w = strings.Trim(w, ",;:{}[]()\"'")
		lw := strings.ToLower(w)
		body := strings.TrimPrefix(lw, "0x")
		onlyHex := strings.Trim(body, "0123456789abcdef") == ""
		// Plain decimals do not count: only 0x words and words with a hex letter.
		if len(w) >= 2 && len(w) <= 8 && onlyHex && (body != lw || strings.Trim(body, "0123456789") != "") {
			n++
		}
	}
	return n*2 >= len(words)
}

const hexRunWords = 6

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
func splitNameToken(token string) (words []string, seps []bool, caps []bool) {
	start := -1
	sep := false
	flush := func(end int) {
		if start >= 0 && end > start {
			words = append(words, strings.ToLower(token[start:end]))
			seps = append(seps, sep)
			caps = append(caps, end-start >= 2 && token[start:end] == strings.ToUpper(token[start:end]) && !digit(token[start]))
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
	return words, seps, caps
}

type nameHit struct {
	words string
	ids   []string
}

// tokenInfo says how much of a token the hits explain and whether it carries a
// word that marks test or stand-in code.
type tokenInfo struct {
	coverage int // percent of the token's words inside some hit
	weakWord bool
}

func (m *nameMatcher) hits(token string) ([]nameHit, tokenInfo) {
	parts, seps, caps := splitNameToken(token)
	if len(parts) > m.rules.MaxTokenWords {
		return nil, tokenInfo{} // a blob (base64, hex, minified code), not a name
	}
	var out []nameHit
	covered := make([]bool, len(parts))
	var info tokenInfo
	for _, w := range parts {
		if m.weakw[w] {
			info.weakWord = true
		}
	}
	for i := range parts {
		key := ""
		var best nameHit
		bestEnd := -1
		if m.skipw[parts[i]] {
			continue
		}
		if ids := m.acronyms[parts[i]]; len(ids) > 0 && caps[i] && !covered[i] && !hexLike(token) {
			best, bestEnd = nameHit{words: parts[i], ids: ids}, i
		}
		lone, digit := false, false // a lone letter (s.rand) joins words only beside a digit (p-256)
		for j := i; j < len(parts) && j < i+m.rules.MaxWords; j++ {
			if m.skipw[parts[j]] {
				continue
			}
			key += parts[j]
			lone = lone || (len(parts[j]) < m.rules.MinLetterWordInRun && !hasDigit(parts[j]))
			digit = digit || hasDigit(parts[j])
			if j > i && lone && !digit {
				continue
			}
			if len(key) <= m.rules.ShortNameMaxLength && j > i && seps[j] {
				continue // short names must be written in one piece: md5, not col-md-5
			}
			if ids := m.names[key]; len(ids) > 0 {
				best = nameHit{words: strings.Join(parts[i:j+1], " "), ids: ids}
				bestEnd = j
			}
		}
		if len(best.ids) > 0 {
			out = append(out, best)
			for k := i; k <= bestEnd; k++ {
				covered[k] = true
			}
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
				for k := range covered {
					covered[k] = true
				}
				break
			}
		}
	}
	// Neutral words (key, type, alg, get ...) neither count for nor against a
	// token: KeyAlgoECDSA256 is as much a name of ECDSA as ECDSA256 is.
	n, total := 0, 0
	for k, w := range parts {
		if m.neutw[w] {
			continue
		}
		total++
		if covered[k] {
			n++
		}
	}
	info.coverage = 100
	if total > 0 {
		info.coverage = n * 100 / total
	}
	return out, info
}

// weakPosition says why a mention sits in a place that does not use the name:
// a preprocessor definition, a test or stand-in identifier, a token mostly made
// of other words, or a sentence in a string. The reason is data driven; ""
// means the position looks like a use (a value, an argument, an import).
func (m *nameMatcher) weakPosition(line []byte, start, end int, info tokenInfo) string {
	trimmed := strings.ToLower(strings.TrimSpace(string(line)))
	for _, p := range m.rules.WeakDirectivePrefixes {
		if strings.HasPrefix(trimmed, p) {
			return "directive"
		}
	}
	if info.weakWord {
		return "test-or-stand-in-name"
	}
	if info.coverage < m.rules.MinCoveragePercent {
		return "low-coverage"
	}
	if m.inProse(line, start, end) {
		return "sentence-in-string"
	}
	return ""
}

// inProse reports whether the token lies inside a quoted string of several
// words, as in a log or error message.
func (m *nameMatcher) inProse(line []byte, start, end int) bool {
	var q byte
	open := 0
	for i := 0; i < start; i++ {
		c := line[i]
		if q == 0 && (c == '"' || c == '\'' || c == '`') {
			q, open = c, i+1
		} else if q != 0 && c == q && (i == 0 || line[i-1] != '\\') {
			q = 0
		}
	}
	if q == 0 {
		return false
	}
	closeAt := len(line)
	for i := end; i < len(line); i++ {
		if line[i] == q && line[i-1] != '\\' {
			closeAt = i
			break
		}
	}
	return len(strings.Fields(string(line[open:closeAt]))) >= m.rules.ProseMinWords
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
		if taken[lineNo] || hexDump(line) {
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
			hitList, info := m.hits(token)
			weak := m.weakPosition(line, start, i, info)
			for _, hit := range hitList {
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
				if weak != "" {
					f.TriageReason = "mention-weak-position"
					f.Detail += " (weak position: " + weak + ")"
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
