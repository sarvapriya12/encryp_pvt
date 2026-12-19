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
	shadows := map[string]bool{}
	comments := spec.LineComments
	if len(comments) == 0 {
		comments = lang.SyntaxFacts(f.Lang).LineComments
	}
	if len(comments) == 0 {
		comments = defaultLineComments
	}
	allowSlashBlock := !spec.NoSlashComments && !lang.SyntaxFacts(f.Lang).NoSlashComments
	inBlock := false
	for n, line := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		trimmed := stripCommentsForImport(string(line), comments, allowSlashBlock, &inBlock)
		for _, prefix := range spec.ModuleDecl {
			if strings.HasPrefix(trimmed, prefix) {
				name := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
				name = strings.TrimLeft(name, ":")
				if end := strings.IndexAny(name, "). \t"); end >= 0 {
					name = name[:end]
				}
				shadows[strings.ToLower(name)] = true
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
			path = strings.Trim(path, `"'`)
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
			if spec.ModuleAtomPrefix != "" && has(line, at, spec.ModuleAtomPrefix) {
				at += len(spec.ModuleAtomPrefix)
			}
			bracket := false
			if spec.BracketType && line[i] == '[' {
				bracket = true
				at++
			}
			if at >= len(line) || !identStart(line[at]) || at > 0 && identPart(line[at-1]) && !bracket {
				i++
				continue
			}
			if spec.AtomArgs != "" && (line[at] < 'a' || line[at] > 'z' || spec.ModuleAtomPrefix != "" && at == start) {
				i++
				continue
			}
			at = identEnd(line, at)
			moduleEnd := at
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
			if spec.AtomArgs != "" {
				if shadows[strings.ToLower(string(line[start+len(spec.ModuleAtomPrefix):moduleEnd]))] || !strings.Contains(rawName, spec.Separators[0]) {
					i = at
					continue
				}
			}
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
			bareOK := spec.RequireImport && !spec.QualifyImport && spec.BindingLang == ""
			if !strings.ContainsAny(rawName, "./:") && !constructor && !bareOK {
				i = at
				continue
			}
			name := normalizeCallSep(rawName)
			if strings.HasSuffix(strings.ToLower(name), ".new") {
				name = name[:len(name)-4]
				constructor = true
			}
			if spec.RequireImport {
				var ok bool
				name, ok = importedCall(name, imports, spec, libraries)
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
			if spec.AtomArgs != "" {
				o.Args = readAtomArgs(line[argAt:], n+1, spec)
			} else if argAt < len(line) && (line[argAt] == '"' || line[argAt] == '\'') {
				q := line[argAt]
				end := argAt + 1
				for end < len(line) && line[end] != q {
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

func normalizeCallSep(raw string) string {
	s := strings.TrimPrefix(raw, "[")
	s = strings.TrimPrefix(s, ":")
	s = strings.ReplaceAll(s, "]::", ".")
	s = strings.ReplaceAll(s, "::", ".")
	s = strings.ReplaceAll(s, "->", ".")
	s = strings.ReplaceAll(s, ":", ".")
	return strings.ReplaceAll(s, "/", ".")
}

// readAtomArgs reads only syntactically certain atoms and numeric tuple heads.
// Other expressions remain unknown; no algorithm vocabulary lives here.
func readAtomArgs(src []byte, line int, spec lang.CallSyntax) []observe.Arg {
	var out []observe.Arg
	for len(out) < 2 && len(src) > 0 {
		src = bytes.TrimLeft(src, " \t")
		if len(src) == 0 || src[0] == ')' {
			break
		}
		a := observe.Arg{Kind: observe.ArgUnknown, Line: line}
		start := 0
		if spec.AtomArgs == "colon" && src[0] == ':' {
			start = 1
		}
		if start < len(src) && src[start] >= 'a' && src[start] <= 'z' && (spec.AtomArgs == "lower" || start == 1) {
			end := identEnd(src, start)
			if end < len(src) && (src[end] == ',' || src[end] == ')' || src[end] == ' ' || src[end] == '\t') {
				a = observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: string(src[start:end]), Line: line}
			}
		}
		if spec.TupleHeadNumber && src[0] == '{' {
			j := 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
				j++
			}
			startNum := j
			for j < len(src) && src[j] >= '0' && src[j] <= '9' {
				j++
			}
			if j > startNum {
				k := j
				for k < len(src) && (src[k] == ' ' || src[k] == '\t') {
					k++
				}
				if k < len(src) && src[k] == ',' {
					a = observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: string(src[startNum:j]), Line: line}
				}
			}
		}
		out = append(out, a)
		depth := 0
		var quote byte
		cut := len(src)
		for j, c := range src {
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '\'' || c == '"' {
				quote = c
				continue
			}
			if c == '{' || c == '[' || c == '(' {
				depth++
			}
			if c == '}' || c == ']' || c == ')' {
				depth--
			}
			if c == ',' && depth == 0 {
				cut = j + 1
				break
			}
			if depth < 0 {
				break
			}
		}
		if cut == len(src) {
			break
		}
		src = src[cut:]
	}
	return out
}

func stripCommentsForImport(line string, comments []string, slashBlock bool, inBlock *bool) string {
	var b strings.Builder
	for i := 0; i < len(line); {
		if *inBlock {
			if i+1 < len(line) && line[i] == '*' && line[i+1] == '/' {
				*inBlock = false
				i += 2
			} else {
				i++
			}
			continue
		}
		if slashBlock && i+1 < len(line) && line[i] == '/' && line[i+1] == '*' {
			*inBlock = true
			i += 2
			continue
		}
		lineComment := false
		for _, c := range comments {
			if strings.HasPrefix(line[i:], c) {
				lineComment = true
				break
			}
		}
		if lineComment {
			break
		}
		b.WriteByte(line[i])
		i++
	}
	return strings.TrimSpace(b.String())
}

func matchesImportLibrary(imp string, libraries map[string]bool) bool {
	lowerRaw := strings.ToLower(imp)
	lowerNorm := strings.ToLower(normalizeCallSep(imp))
	if libraries[lowerRaw] || libraries[lowerNorm] {
		return true
	}
	for lib := range libraries {
		if strings.HasPrefix(lowerRaw, lib+"/") || strings.HasPrefix(lowerNorm, lib+".") {
			return true
		}
	}
	return false
}

func importedCall(name string, imports []string, spec lang.CallSyntax, libraries map[string]bool) (string, bool) {
	for _, imp := range imports {
		if spec.QualifyImport {
			if strings.HasPrefix(name, imp+".") {
				return name, true
			}
			short := imp[strings.LastIndexByte(imp, '.')+1:]
			if strings.HasPrefix(name, short+".") {
				return imp + name[len(short):], true
			}
			continue
		}
		if !matchesImportLibrary(imp, libraries) {
			continue
		}
		normImp := normalizeCallSep(imp)
		if strings.HasPrefix(name, normImp+".") && (spec.BindingLang != "" || !strings.Contains(normImp, ".")) {
			return strings.TrimPrefix(name, normImp+"."), true
		}
		if spec.BindingLang == "" || strings.Count(name, ".") <= 1 {
			return name, true
		}
	}
	return "", false
}
