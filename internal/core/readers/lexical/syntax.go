package lexical

import (
	"bytes"
	"context"
	"regexp"
	"strings"

	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
)

var groupedImport = regexp.MustCompile(`\[([A-Za-z_][\w.]*)\s+([A-Za-z_][\w]*)\]`)
var parenImport = regexp.MustCompile(`\(([A-Za-z_][\w.]*)\s+([A-Za-z_][\w]*)\)`)

// readSyntax uses the language's table row to read imports before calls. The
// import check happens here because ObsLang changes the observation vocabulary
// before the scan matcher sees it.
func readSyntax(ctx context.Context, f observe.File, spec lang.CallSyntax, libraries map[string]bool) ([]observe.Observation, error) {
	lines := bytes.Split(f.Content, []byte{'\n'})
	var out []observe.Observation
	var imports []string
	comments := spec.LineComments
	if len(comments) == 0 {
		comments = lang.SyntaxFacts(f.Lang).LineComments
	}
	if len(comments) == 0 {
		comments = defaultLineComments
	}
	for n, line := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(string(line))
		for _, comment := range comments {
			if k := strings.Index(trimmed, comment); k >= 0 {
				trimmed = strings.TrimSpace(trimmed[:k])
			}
		}
		for _, prefix := range spec.ImportPrefixes {
			if !strings.HasPrefix(strings.ToLower(trimmed), strings.ToLower(prefix)) {
				continue
			}
			path := strings.TrimSpace(trimmed[len(prefix):])
			path = strings.TrimRight(path, ";")
			if k := strings.IndexAny(path, " \t#"); k >= 0 {
				path = path[:k]
			}
			if path != "" {
				imports = append(imports, path)
				o := f.New(observe.KindImport, n+1, 1)
				o.Symbol, o.Raw = path, observe.ClipRaw(trimmed)
				out = append(out, o)
			}
		}
		for _, head := range spec.GroupedImports {
			if !strings.Contains(trimmed, "("+head+" ") {
				continue
			}
			matches := append(groupedImport.FindAllStringSubmatch(trimmed, -1), parenImport.FindAllStringSubmatch(trimmed, -1)...)
			for _, m := range matches {
				path := m[1] + "." + m[2]
				imports = append(imports, path)
				o := f.New(observe.KindImport, n+1, 1)
				o.Symbol, o.Raw = path, observe.ClipRaw(trimmed)
				out = append(out, o)
			}
		}
	}
	var blockEnd string
	for n, line := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for i := 0; i < len(line); {
			if blockEnd != "" {
				if has(line, i, blockEnd) {
					i += len(blockEnd)
					blockEnd = ""
				} else {
					i++
				}
				continue
			}
			if !spec.NoSlashComments && !lang.SyntaxFacts(f.Lang).NoSlashComments && has(line, i, "/*") {
				blockEnd = "*/"
				i += 2
				continue
			}
			if matchLineComment(comments, line, i) {
				break
			}
			if line[i] == '\'' || line[i] == '"' || line[i] == '`' {
				q := line[i]
				i++
				for i < len(line) && line[i] != q {
					if line[i] == '\\' && i+1 < len(line) {
						i++
					}
					i++
				}
				if i < len(line) {
					i++
				}
				continue
			}
			start, at := i, i
			bracket := false
			if spec.BracketType && line[i] == '[' {
				bracket = true
				at++
			}
			if at >= len(line) || !identStart(line[at]) || at > 0 && identPart(line[at-1]) && !bracket {
				i++
				continue
			}
			at = identEnd(line, at)
			for {
				matched := false
				for _, sep := range spec.Separators {
					if has(line, at, sep) && at+len(sep) < len(line) && identStart(line[at+len(sep)]) {
						at = identEnd(line, at+len(sep))
						matched = true
						break
					}
				}
				if !matched {
					break
				}
			}
			if bracket && !bytes.Contains(line[start:at], []byte("]::")) {
				i = at
				continue
			}
			rawName := string(line[start:at])
			callAt := at
			for callAt < len(line) && (line[callAt] == ' ' || line[callAt] == '\t') {
				callAt++
			}
			prefix := spec.PrefixCall && start > 0 && line[start-1] == '(' && callAt > at
			constructor := false
			for _, word := range spec.Constructors {
				if strings.EqualFold(rawName, strings.TrimSpace(word)) && callAt < len(line) && identStart(line[callAt]) {
					start, at = callAt, identEnd(line, callAt)
					for at < len(line) && line[at] == '.' && at+1 < len(line) && identStart(line[at+1]) {
						at = identEnd(line, at+1)
					}
					rawName = string(line[start:at])
					callAt = at
					for callAt < len(line) && (line[callAt] == ' ' || line[callAt] == '\t') {
						callAt++
					}
					constructor = true
					break
				}
			}
			if callAt >= len(line) || line[callAt] != '(' && !prefix {
				i = at
				continue
			}
			if !strings.ContainsAny(rawName, "./:") && !constructor {
				i = at
				continue
			}
			name := rawName
			name = strings.TrimPrefix(name, "[")
			name = strings.ReplaceAll(name, "]::", ".")
			name = strings.ReplaceAll(name, "::", ".")
			name = strings.ReplaceAll(name, "/", ".")
			if strings.HasSuffix(strings.ToLower(name), ".new") {
				name = name[:len(name)-4]
				constructor = true
			}
			if spec.RequireImport {
				var ok bool
				name, ok = importedCall(name, imports, spec.QualifyImport, libraries)
				if !ok {
					i = at
					continue
				}
			}
			o := f.New(observe.KindCall, n+1, start+1)
			o.Symbol = name
			o.MaxConfidence = "low"
			argAt := callAt + 1
			if prefix {
				argAt = callAt
			}
			for argAt < len(line) && (line[argAt] == ' ' || line[argAt] == '\t') {
				argAt++
			}
			if argAt < len(line) && line[argAt] == '"' {
				end := argAt + 1
				for end < len(line) && line[end] != '"' {
					if line[end] == '\\' && end+1 < len(line) {
						end++
					}
					end++
				}
				if end < len(line) {
					o.Args = []observe.Arg{{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: string(line[argAt+1 : end]), Line: n + 1}}
				}
			}
			rawEnd := callAt
			if !prefix {
				rawEnd++
			}
			o.Raw = observe.ClipRaw(string(line[start:rawEnd]))
			out = append(out, o)
			i = at
		}
	}
	observe.Sort(out)
	return out, nil
}

func importedCall(name string, imports []string, qualify bool, libraries map[string]bool) (string, bool) {
	for _, imp := range imports {
		if qualify {
			if strings.HasPrefix(name, imp+".") {
				return name, true
			}
			short := imp[strings.LastIndexByte(imp, '.')+1:]
			if strings.HasPrefix(name, short+".") {
				return imp + name[len(short):], true
			}
			continue
		}
		if !libraries[strings.ToLower(imp)] {
			continue
		}
		if strings.HasPrefix(name, imp+".") {
			return strings.TrimPrefix(name, imp+"."), true
		}
		if strings.Count(name, ".") <= 1 {
			return name, true
		}
	}
	return "", false
}
