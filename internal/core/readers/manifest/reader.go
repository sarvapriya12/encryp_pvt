package manifest

import (
	"context"
	"encoding/json"
	"path"
	"regexp"
	"strings"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

// requirement is one PEP 508 line: a name, optional extras, an optional version
// and an optional marker or comment. Options (-r, -e) and URLs do not match.
var requirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:\[[^\]]*\])?\s*(?:(?:===|==|>=|<=|~=|!=|>|<)\s*([^;#]*[^;#\s]))?\s*(?:[;#].*)?$`)
var projectRef = regexp.MustCompile(`(?i)<PackageReference\s+[^>]*Include="([^"]+)"[^>]*Version="([^"]+)"`)
var xmlArtifact = regexp.MustCompile(`(?s)<dependency>\s*(.*?)\s*</dependency>`)
var xmlField = regexp.MustCompile(`<([A-Za-z]+)>\s*([^<]+)\s*</[A-Za-z]+>`)

// tomlArrayLine reads quoted string values in one TOML array line. A closing
// bracket or comment inside a quoted requirement (for example pkg[extra])
// cannot end the array.
func tomlArrayLine(raw string) ([]string, bool) {
	var values []string
	quote, start, escaped := byte(0), 0, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && !escaped {
				escaped = true
				continue
			}
			if c == quote && !escaped {
				values = append(values, raw[start:i])
				quote = 0
			}
			escaped = false
			continue
		}
		switch c {
		case '"', '\'':
			quote, start = c, i+1
		case '#':
			return values, false
		case ']':
			return values, true
		}
	}
	return values, false
}

func withoutXMLComments(src []byte) []byte {
	out := append([]byte(nil), src...)
	for start := 0; start < len(out); {
		i := strings.Index(string(out[start:]), "<!--")
		if i < 0 {
			break
		}
		i += start
		j := strings.Index(string(out[i+4:]), "-->")
		if j < 0 {
			j = len(out) - i - 4
		}
		end := i + 4 + j + 3
		if end > len(out) {
			end = len(out)
		}
		for k := i; k < end; k++ {
			if out[k] != '\r' && out[k] != '\n' {
				out[k] = ' '
			}
		}
		start = end
	}
	return out
}

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	li := lines.NewLineIndex(f.Content)
	name := strings.ToLower(path.Base(f.Path))
	var out []observe.Observation
	add := func(line, col int, sym, val, raw string) {
		if sym == "" {
			return
		}
		o := f.New(observe.KindDependency, line, col)
		o.Symbol = observe.Sanitize(sym)
		o.Value = observe.Sanitize(val)
		o.Raw = observe.ClipRaw(raw)
		out = append(out, o)
	}
	switch name {
	case "pyproject.toml":
		// PEP 621 dependency arrays. Keep the section and array state explicit so
		// unrelated quoted TOML values do not become dependency leads.
		section, inArray := "", false
		for n := 1; n <= li.Count(); n++ {
			raw := strings.TrimSpace(string(li.Text(n)))
			if strings.HasPrefix(raw, "[") && !inArray {
				section = raw
				continue
			}
			if !inArray {
				if section != "[project]" && section != "[project.optional-dependencies]" {
					continue
				}
				key, value, ok := strings.Cut(raw, "=")
				if !ok || !strings.HasPrefix(strings.TrimSpace(value), "[") {
					continue
				}
				if section == "[project]" && strings.TrimSpace(key) != "dependencies" {
					continue
				}
				inArray = true
				raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "["))
			}
			values, closed := tomlArrayLine(raw)
			for _, value := range values {
				if dep := requirement.FindStringSubmatch(value); dep != nil {
					col := strings.Index(string(li.Text(n)), value) + 1
					add(n, col, dep[1], dep[2], string(li.Text(n)))
				}
			}
			inArray = !closed
		}
	case "package.json":
		var root map[string]json.RawMessage
		if json.Unmarshal(f.Content, &root) == nil {
			for _, group := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
				var deps map[string]string
				if json.Unmarshal(root[group], &deps) == nil {
					for k, v := range deps {
						for n := 1; n <= li.Count(); n++ {
							raw := string(li.Text(n))
							needle := "\"" + k + "\""
							if col := strings.Index(raw, needle); col >= 0 {
								add(n, col+1, k, v, raw)
								break
							}
						}
					}
				}
			}
		}
	case "pom.xml":
		s := string(withoutXMLComments(f.Content))
		for _, loc := range xmlArtifact.FindAllStringIndex(s, -1) {
			block := s[loc[0]:loc[1]]
			fields := map[string]string{}
			for _, m := range xmlField.FindAllStringSubmatch(block, -1) {
				fields[m[1]] = strings.TrimSpace(m[2])
			}
			if fields["artifactId"] != "" {
				at := loc[0]
				if p := strings.Index(block, "<artifactId>"); p >= 0 {
					at += p + len("<artifactId>")
				}
				line, col := li.Position(at)
				sym := fields["artifactId"]
				if fields["groupId"] != "" {
					sym = fields["groupId"] + ":" + sym
				}
				add(line, col, sym, fields["version"], block)
			}
		}
	case "app.csproj":
		clean := lines.NewLineIndex(withoutXMLComments(f.Content))
		for n := 1; n <= clean.Count(); n++ {
			raw := string(clean.Text(n))
			if m := projectRef.FindStringSubmatchIndex(raw); m != nil {
				add(n, m[2]+1, raw[m[2]:m[3]], raw[m[4]:m[5]], raw)
			}
		}
	case "go.mod":
		for n := 1; n <= li.Count(); n++ {
			raw := strings.TrimSpace(string(li.Text(n)))
			if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "module ") || strings.HasPrefix(raw, "go ") {
				continue
			}
			raw = strings.TrimPrefix(raw, "require ")
			p := strings.Fields(raw)
			if len(p) >= 2 && strings.Contains(p[0], "/") {
				add(n, 1, p[0], p[1], raw)
			}
		}
	case "requirements.txt", "requirements.in", "constraints.txt":
		for n := 1; n <= li.Count(); n++ {
			raw := strings.TrimSpace(string(li.Text(n)))
			if strings.HasPrefix(raw, "#") {
				continue
			}
			if m := requirement.FindStringSubmatch(raw); m != nil {
				add(n, 1, m[1], m[2], raw)
			}
		}
	case "cargo.toml":
		in := false
		for n := 1; n <= li.Count(); n++ {
			raw := strings.TrimSpace(string(li.Text(n)))
			if strings.HasPrefix(raw, "#") {
				continue
			}
			if strings.HasPrefix(raw, "[") {
				in = strings.Contains(raw, "dependencies")
				continue
			}
			if !in {
				continue
			}
			if k, v, ok := strings.Cut(raw, "="); ok {
				k = strings.TrimSpace(k)
				v = strings.Trim(strings.TrimSpace(v), "\"'")
				if strings.HasPrefix(v, "{") {
					v = ""
				}
				add(n, 1, k, v, raw)
			}
		}
	}
	observe.Sort(out)
	return out, nil
}
