package resolve

import (
	"bytes"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ConfigValue is one value a config key has in one file.
type ConfigValue struct {
	Key   string
	Value string
	File  string
	Line  int
}

// ConfigSource finds the values of a config key in a repository's config
// files. The scanner builds the built-in one (ConfigIndex); the interface lets
// a later reader (a real YAML, TOML or JSON reader from another stage) replace
// it without changing the lookup.
type ConfigSource interface {
	// Lookup returns every value the key has, in file and line order. The
	// match is on whole dotted segments: key "hash.algo" matches the entry
	// "app.hash.algo", never "hash.algorithm".
	Lookup(key string) []ConfigValue
	// Files is the number of config files that were read.
	Files() int
}

// ConfigFile is a config file's path and content.
type ConfigFile struct {
	Path    string
	Content []byte
}

// IsConfigName reports whether the built-in reader reads a file of this path:
// .properties, .env, .env.* and *.env files, and .yml/.yaml files except the
// scanner's own .encryp.yml.
func IsConfigName(p string) bool {
	return configFormat(p) != ""
}

// IsSharedConfigName reports whether p is a config file of a kind projects
// commit: .properties and YAML. Env files are left out, because they are where
// untracked secrets live.
func IsSharedConfigName(p string) bool {
	f := configFormat(p)
	return f != "" && f != "env"
}

func configFormat(p string) string {
	base := path.Base(p)
	lower := strings.ToLower(base)
	switch {
	case lower == ".encryp.yml" || lower == ".encryp.yaml":
		return ""
	case strings.HasSuffix(lower, ".properties"):
		return "properties"
	case lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".env"):
		return "env"
	case strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml"):
		return "yaml"
	}
	return ""
}

// ConfigIndex is the built-in config source: a strict, line-based reader of
// .properties, .env and YAML files. It reads plain scalar values only. What it
// cannot read it skips (and counts); it never guesses a value: anchors, tags,
// block and flow collections, multi-line scalars and interpolation
// (${VAR}) are not values here.
type ConfigIndex struct {
	entries []ConfigValue
	files   int
	skipped int
}

// NewConfigIndex reads the files. Files of other formats are ignored.
func NewConfigIndex(files []ConfigFile) *ConfigIndex {
	ix := &ConfigIndex{}
	sorted := append([]ConfigFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	for _, f := range sorted {
		format := configFormat(f.Path)
		if format == "" || bytes.IndexByte(f.Content, 0) >= 0 {
			continue
		}
		content := bytes.TrimPrefix(f.Content, []byte("\xef\xbb\xbf"))
		text := string(bytes.ToValidUTF8(content, []byte("�")))
		ix.files++
		var es []ConfigValue
		var skipped int
		switch format {
		case "properties":
			es, skipped = readProperties(f.Path, text)
		case "env":
			es, skipped = readEnv(f.Path, text)
		case "yaml":
			es, skipped = readYAML(f.Path, text)
		}
		ix.entries = append(ix.entries, es...)
		ix.skipped += skipped
	}
	return ix
}

// Files implements ConfigSource.
func (ix *ConfigIndex) Files() int { return ix.files }

// Skipped is the number of lines the reader could not read as a plain value.
func (ix *ConfigIndex) Skipped() int { return ix.skipped }

// Entries returns every value read, in file and line order.
func (ix *ConfigIndex) Entries() []ConfigValue { return append([]ConfigValue(nil), ix.entries...) }

// Lookup implements ConfigSource.
func (ix *ConfigIndex) Lookup(key string) []ConfigValue {
	if key == "" {
		return nil
	}
	var out []ConfigValue
	for _, e := range ix.entries {
		if e.Key == key || strings.HasSuffix(e.Key, "."+key) {
			out = append(out, e)
		}
	}
	return out
}

func splitLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}

// readProperties reads a Java .properties file: "key=value", "key: value" or
// "key value", "#" and "!" comments, a trailing backslash continues the value
// on the next line.
func readProperties(file, text string) (out []ConfigValue, skipped int) {
	lines := splitLines(text)
	for i := 0; i < len(lines); i++ {
		start := i + 1
		line := strings.TrimLeft(lines[i], " \t\f")
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		for endsWithOddBackslash(line) && i+1 < len(lines) {
			i++
			line = line[:len(line)-1] + strings.TrimLeft(lines[i], " \t\f")
		}
		k, v, ok := splitProperty(line)
		if !ok || k == "" {
			skipped++
			continue
		}
		out = append(out, ConfigValue{Key: unescapeProp(k), Value: unescapeProp(v), File: file, Line: start})
	}
	return out, skipped
}

func endsWithOddBackslash(s string) bool {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

func splitProperty(line string) (k, v string, ok bool) {
	i := 0
	for i < len(line) {
		c := line[i]
		if c == '\\' {
			i += 2
			continue
		}
		if c == '=' || c == ':' || c == ' ' || c == '\t' || c == '\f' {
			break
		}
		i++
	}
	if i > len(line) {
		i = len(line)
	}
	k = line[:i]
	rest := strings.TrimLeft(line[i:], " \t\f")
	if rest != "" && (rest[0] == '=' || rest[0] == ':') {
		rest = strings.TrimLeft(rest[1:], " \t\f")
	}
	return k, strings.TrimRight(rest, "\r"), true
}

func unescapeProp(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'f':
			b.WriteByte('\f')
		case 'u':
			if i+4 < len(s) {
				if n, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil && utf8.ValidRune(rune(n)) {
					b.WriteRune(rune(n))
					i += 4
					continue
				}
			}
			b.WriteByte('u')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func validEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c == '_' || c == '.' || c == '-' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// readEnv reads a dotenv file: KEY=VALUE, an optional "export ", quoted values,
// "#" comments (a value's own comment must follow whitespace).
func readEnv(file, text string) (out []ConfigValue, skipped int) {
	for i, raw := range splitLines(text) {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			skipped++
			continue
		}
		k := strings.TrimSpace(line[:eq])
		if !validEnvKey(k) {
			skipped++
			continue
		}
		v, ok := scalarValue(strings.TrimSpace(line[eq+1:]))
		if !ok {
			skipped++
			continue
		}
		out = append(out, ConfigValue{Key: k, Value: v, File: file, Line: i + 1})
	}
	return out, skipped
}

// scalarValue reads a plain or quoted scalar and drops a trailing comment.
// Values with substitutions ($VAR, ${VAR}) are not values.
func scalarValue(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		end := -1
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' && q == '"' {
				i++
				continue
			}
			if s[i] == q {
				end = i
				break
			}
		}
		if end < 0 {
			return "", false
		}
		rest := strings.TrimSpace(s[end+1:])
		if rest != "" && rest[0] != '#' {
			return "", false
		}
		v := s[1:end]
		if q == '"' && strings.Contains(v, "$") {
			return "", false
		}
		return v, true
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if s != "" && s[0] == '#' {
		return "", true
	}
	if strings.Contains(s, "$") {
		return "", false
	}
	return s, true
}

// readYAML flattens the plain scalar entries of a YAML file into dotted keys.
// It understands block mappings by indentation, "key: value" lines, "- KEY=VALUE"
// items (the environment list form of compose files) and "---" document
// separators; everything else (flow collections, block scalars, anchors, tags,
// complex keys) is skipped and counted.
func readYAML(file, text string) (out []ConfigValue, skipped int) {
	type level struct {
		indent int
		name   string
	}
	var stack []level
	path := func(extra string) string {
		var parts []string
		for _, l := range stack {
			parts = append(parts, l.name)
		}
		parts = append(parts, extra)
		return strings.Join(parts, ".")
	}
	for i, raw := range splitLines(text) {
		if strings.ContainsRune(raw, '\t') && strings.TrimLeft(raw, " ") != strings.TrimLeft(raw, " \t") {
			skipped++
			continue // tabs may not indent YAML
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		if trimmed == "---" || trimmed == "..." || strings.HasPrefix(trimmed, "--- ") {
			stack = nil
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		if strings.HasPrefix(trimmed, "- ") {
			item := strings.TrimSpace(trimmed[2:])
			if eq := strings.IndexByte(item, '='); eq > 0 && validEnvKey(item[:eq]) {
				if v, ok := scalarValue(strings.TrimSpace(item[eq+1:])); ok {
					out = append(out, ConfigValue{Key: path(item[:eq]), Value: v, File: file, Line: i + 1})
					continue
				}
			}
			skipped++
			continue
		}
		colon := yamlKeyEnd(trimmed)
		if colon < 0 {
			skipped++
			continue
		}
		key := strings.Trim(strings.TrimSpace(trimmed[:colon]), `"'`)
		rest := strings.TrimSpace(trimmed[colon+1:])
		if key == "" {
			skipped++
			continue
		}
		if rest == "" || rest[0] == '#' {
			stack = append(stack, level{indent: indent, name: key})
			continue
		}
		switch rest[0] {
		case '|', '>', '[', '{', '&', '*', '!', '%', '@', '`':
			skipped++
			continue
		}
		v, ok := scalarValue(rest)
		if !ok {
			skipped++
			continue
		}
		out = append(out, ConfigValue{Key: path(key), Value: v, File: file, Line: i + 1})
	}
	return out, skipped
}

// yamlKeyEnd returns the index of the ':' that ends a mapping key (followed by
// a space or the end of the line), or -1.
func yamlKeyEnd(s string) int {
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote != 0:
			if c == inQuote {
				inQuote = 0
			}
		case c == '"' || c == '\'':
			if i == 0 {
				inQuote = c
			}
		case c == ':' && (i+1 == len(s) || s[i+1] == ' '):
			return i
		}
	}
	return -1
}
