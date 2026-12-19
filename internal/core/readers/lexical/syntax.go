package lexical

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"sync"

	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
)

var groupedImport = regexp.MustCompile(`\[([A-Za-z_][\w.]*)\s+([A-Za-z_][\w]*)\]`)
var parenImport = regexp.MustCompile(`\(([A-Za-z_][\w.]*)\s+([A-Za-z_][\w]*)\)`)

var regexCache sync.Map // string -> *regexp.Regexp

func compilePattern(pat string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(pat); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, err
	}
	regexCache.Store(pat, re)
	return re, nil
}

type importEntry struct {
	module    string
	alias     string
	hasAlias  bool
	qualified bool
	hiding    bool
	hasList   bool
	items     map[string]bool
}

type commentSpec struct {
	lineComments  []string
	blockStart    string
	blockEnd      string
	nested        bool
	bracketBlocks bool
}

func commentRules(fLang string, spec lang.CallSyntax) commentSpec {
	syn := lang.SyntaxFacts(fLang)
	comments := spec.LineComments
	if len(comments) == 0 {
		comments = syn.LineComments
	}
	if len(comments) == 0 {
		comments = defaultLineComments
	}
	blockStart, blockEnd := spec.BlockCommentStart, spec.BlockCommentEnd
	if blockStart == "" && !spec.NoSlashComments && !syn.NoSlashComments {
		blockStart, blockEnd = "/*", "*/"
	}
	return commentSpec{
		lineComments:  comments,
		blockStart:    blockStart,
		blockEnd:      blockEnd,
		nested:        spec.NestedBlockComments,
		bracketBlocks: syn.BracketBlockComments,
	}
}

// maskContent replaces comments (and optionally string/char literals) with spaces,
// preserving byte offsets and newline positions.
func maskContent(content []byte, fLang string, spec lang.CallSyntax, maskStrings bool) []byte {
	cs := commentRules(fLang, spec)
	out := make([]byte, len(content))
	copy(out, content)
	blockDepth := 0
	curStart, curEnd := cs.blockStart, cs.blockEnd
	nested := cs.nested
	for i := 0; i < len(content); {
		if blockDepth > 0 {
			if nested && curStart != "" && has(content, i, curStart) {
				blockDepth++
				blankRange(out, i, i+len(curStart))
				i += len(curStart)
				continue
			}
			if curEnd != "" && has(content, i, curEnd) {
				blockDepth--
				blankRange(out, i, i+len(curEnd))
				i += len(curEnd)
				if blockDepth == 0 {
					curStart, curEnd, nested = cs.blockStart, cs.blockEnd, cs.nested
				}
				continue
			}
			if content[i] != '\n' {
				out[i] = ' '
			}
			i++
			continue
		}
		if cs.bracketBlocks && has(content, i, "--[[") {
			curStart, curEnd, nested = "", "]]", false
			blockDepth = 1
			blankRange(out, i, i+4)
			i += 4
			continue
		}
		if cs.bracketBlocks && has(content, i, "[[") {
			curStart, curEnd, nested = "", "]]", false
			blockDepth = 1
			blankRange(out, i, i+2)
			i += 2
			continue
		}
		if cs.blockStart != "" && cs.blockEnd != "" && has(content, i, cs.blockStart) {
			curStart, curEnd, nested = cs.blockStart, cs.blockEnd, cs.nested
			blockDepth = 1
			blankRange(out, i, i+len(cs.blockStart))
			i += len(cs.blockStart)
			continue
		}
		if matchLineComment(cs.lineComments, content, i) {
			for i < len(content) && content[i] != '\n' {
				out[i] = ' '
				i++
			}
			continue
		}
		if content[i] == '\'' || content[i] == '"' || content[i] == '`' {
			q := content[i]
			if q == '\'' && spec.IdentApostrophe && i > 0 && isIdentPart(content[i-1], true) {
				i++
				continue
			}
			if q == '\'' && !hasClosingQuoteOnLine(content, i+1, '\'', spec.CaseInsensitive) {
				i++
				continue
			}
			end := scanQuotedEnd(content, i, q, spec.CaseInsensitive)
			if maskStrings {
				blankRange(out, i, end)
			}
			i = end
			continue
		}
		i++
	}
	return out
}

func blankRange(b []byte, from, to int) {
	for k := from; k < to && k < len(b); k++ {
		if b[k] != '\n' {
			b[k] = ' '
		}
	}
}

func hasClosingQuoteOnLine(b []byte, start int, q byte, sqlDoubled bool) bool {
	for i := start; i < len(b) && b[i] != '\n'; i++ {
		if b[i] == '\\' && i+1 < len(b) && b[i+1] != '\n' {
			i++
			continue
		}
		if b[i] == q {
			if sqlDoubled && q == '\'' && i+1 < len(b) && b[i+1] == '\'' {
				i++
				continue
			}
			return true
		}
	}
	return false
}

func scanQuotedEnd(b []byte, start int, q byte, sqlDoubled bool) int {
	i := start + 1
	for i < len(b) && b[i] != '\n' {
		if b[i] == '\\' && i+1 < len(b) && b[i+1] != '\n' {
			i += 2
			continue
		}
		if b[i] == q {
			if sqlDoubled && q == '\'' && i+1 < len(b) && b[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return i
}

// readSyntax uses the language's table row to read imports, shadows, statement
// calls, calls, and knowledge-listed references.
func readSyntax(ctx context.Context, f observe.File, spec lang.CallSyntax, libraries map[string]bool, references map[string]string) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	origLines := bytes.Split(f.Content, []byte{'\n'})
	noComments := maskContent(f.Content, f.Lang, spec, false)
	commentFreeLines := bytes.Split(noComments, []byte{'\n'})
	codeOnly := maskContent(f.Content, f.Lang, spec, true)
	codeLines := bytes.Split(codeOnly, []byte{'\n'})

	var out []observe.Observation
	var imports []string
	var importEntries []importEntry
	var skipLines map[int]bool
	if spec.ImportListSyntax {
		var impObs []observe.Observation
		importEntries, skipLines, impObs = parseImportList(commentFreeLines, f, spec)
		for _, imp := range importEntries {
			imports = append(imports, imp.module)
		}
		out = append(out, impObs...)
	} else {
		for n, line := range commentFreeLines {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			trimmed := strings.TrimSpace(string(line))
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
	}

	shadowed, err := collectShadows(codeOnly, spec)
	if err != nil {
		return nil, err
	}
	stmtObs, err := emitStatementCalls(codeOnly, f, spec, shadowed)
	if err != nil {
		return nil, err
	}
	out = append(out, stmtObs...)
	moduleShadows := map[string]bool{}
	for _, line := range commentFreeLines {
		trimmed := strings.TrimSpace(string(line))
		for _, prefix := range spec.ModuleDecl {
			if strings.HasPrefix(trimmed, prefix) {
				name := strings.TrimLeft(strings.TrimSpace(strings.TrimPrefix(trimmed, prefix)), ":")
				if end := strings.IndexAny(name, "). \t"); end >= 0 {
					name = name[:end]
				}
				moduleShadows[strings.ToLower(name)] = true
			}
		}
	}

	for n, line := range codeLines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if skipLines[n] {
			continue
		}
		for i := 0; i < len(line); {
			start, at := i, i
			if spec.ModuleAtomPrefix != "" && has(line, at, spec.ModuleAtomPrefix) {
				at += len(spec.ModuleAtomPrefix)
			}
			bracket := false
			if spec.BracketType && line[i] == '[' {
				bracket = true
				at++
			}
			if at >= len(line) || !identStart(line[at]) || at > 0 && isIdentPart(line[at-1], spec.IdentApostrophe) && !bracket {
				i++
				continue
			}
			if spec.AtomArgs != "" && (line[at] < 'a' || line[at] > 'z' || spec.ModuleAtomPrefix != "" && at == start) {
				i++
				continue
			}
			moduleEnd := identEndWith(line, at, spec.IdentApostrophe)
			at = readIdentChain(line, at, spec)
			if bracket && !bytes.Contains(line[start:at], []byte("]::")) {
				i = at
				continue
			}
			rawName := string(line[start:at])
			if spec.AtomArgs != "" {
				module := strings.ToLower(string(line[start+len(spec.ModuleAtomPrefix) : moduleEnd]))
				if moduleShadows[module] || !strings.Contains(rawName, spec.Separators[0]) {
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
					start = callAt
					at = identEndWith(line, callAt, spec.IdentApostrophe)
					for at < len(line) && line[at] == '.' && at+1 < len(line) && identStart(line[at+1]) {
						at = identEndWith(line, at+1, spec.IdentApostrophe)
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
			isCall := callAt < len(line) && (line[callAt] == '(' || prefix)
			if !isCall {
				if len(references) > 0 && spec.ImportListSyntax {
					if refSym, ok := resolveReference(rawName, importEntries, shadowed, references); ok {
						o := f.New(observe.KindReference, n+1, start+1)
						o.Symbol = refSym
						o.Raw = observe.ClipRaw(rawName)
						o.MaxConfidence = "low"
						out = append(out, o)
					}
				}
				i = at
				continue
			}
			bareOK := (spec.RequireImport && !spec.QualifyImport && spec.BindingLang == "") || spec.BareCalls
			if !strings.ContainsAny(rawName, "./:") && !constructor && !bareOK {
				i = at
				continue
			}
			name := normalizeCallSep(rawName)
			if strings.HasSuffix(strings.ToLower(name), ".new") {
				name = name[:len(name)-4]
				constructor = true
			}
			if spec.CaseInsensitive {
				name = strings.ToLower(name)
			}
			if shadowed[name] {
				i = at
				continue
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
			if prefix {
				o.Args = extractPrefixArg0(origLines[n], at, n+1)
				o.Raw = observe.ClipRaw(string(origLines[n][start:at]))
			} else if spec.AtomArgs != "" {
				o.Args = readAtomArgs(origLines[n][callAt+1:], n+1, spec)
				o.Raw = observe.ClipRaw(string(origLines[n][start : callAt+1]))
			} else {
				args, endCol, sameLine := extractCallArgs(origLines, n, callAt+1, f.Lang, spec)
				o.Args = args
				if sameLine && endCol >= start {
					o.Raw = observe.ClipRaw(string(origLines[n][start : endCol+1]))
				} else {
					o.Raw = observe.ClipRaw(string(origLines[n][start : callAt+1]))
				}
			}
			out = append(out, o)
			i = at
		}
	}
	observe.Sort(out)
	return out, nil
}

func readIdentChain(line []byte, at int, spec lang.CallSyntax) int {
	at = identEndWith(line, at, spec.IdentApostrophe)
	for {
		matched := false
		for _, sep := range spec.Separators {
			if has(line, at, sep) && at+len(sep) < len(line) && identStart(line[at+len(sep)]) {
				at = identEndWith(line, at+len(sep), spec.IdentApostrophe)
				matched = true
				break
			}
		}
		if !matched {
			break
		}
	}
	return at
}

func isIdentPart(c byte, apostrophe bool) bool {
	return identPart(c) || (apostrophe && c == '\'')
}

func identEndWith(line []byte, i int, apostrophe bool) int {
	for i < len(line) && isIdentPart(line[i], apostrophe) {
		i++
	}
	return i
}

func collectShadows(codeOnly []byte, spec lang.CallSyntax) (map[string]bool, error) {
	if len(spec.ShadowPatterns) == 0 {
		return nil, nil
	}
	shadowed := make(map[string]bool)
	for _, pat := range spec.ShadowPatterns {
		re, err := compilePattern(pat)
		if err != nil {
			return nil, err
		}
		for _, m := range re.FindAllSubmatch(codeOnly, -1) {
			for _, g := range m[1:] {
				if len(g) == 0 {
					continue
				}
				name := normalizeCallSep(string(g))
				if spec.CaseInsensitive {
					name = strings.ToLower(name)
				}
				shadowed[name] = true
			}
		}
	}
	return shadowed, nil
}

func emitStatementCalls(codeOnly []byte, f observe.File, spec lang.CallSyntax, shadowed map[string]bool) ([]observe.Observation, error) {
	if len(spec.StatementCalls) == 0 {
		return nil, nil
	}
	var out []observe.Observation
	for _, sc := range spec.StatementCalls {
		re, err := compilePattern(sc.Pattern)
		if err != nil {
			return nil, err
		}
		sym := sc.Symbol
		if spec.CaseInsensitive {
			sym = strings.ToLower(sym)
		}
		if shadowed[sym] {
			continue
		}
		for _, idx := range re.FindAllSubmatchIndex(codeOnly, -1) {
			line, col := offsetLineCol(codeOnly, idx[0])
			o := f.New(observe.KindCall, line, col)
			o.Symbol = sym
			o.MaxConfidence = "low"
			o.Raw = observe.ClipRaw(string(codeOnly[idx[0]:idx[1]]))
			if len(idx) >= 4 && idx[2] >= 0 {
				argLine, _ := offsetLineCol(codeOnly, idx[2])
				argText := strings.TrimSpace(string(codeOnly[idx[2]:idx[3]]))
				if isNumberLit(argText) {
					o.Args = []observe.Arg{{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: argText, Line: argLine}}
				} else if argText != "" {
					o.Args = []observe.Arg{{Kind: observe.ArgIdentifier, Value: argText, Line: argLine}}
				}
			}
			out = append(out, o)
		}
	}
	return out, nil
}

func offsetLineCol(b []byte, off int) (int, int) {
	line := 1 + bytes.Count(b[:off], []byte{'\n'})
	lastNL := bytes.LastIndexByte(b[:off], '\n')
	col := off - lastNL
	return line, col
}

// parseImportList parses Haskell-style imports (including qualified, as, hiding,
// and parenthesized export lists across continuation lines) and records import/module
// lines to skip during reference scanning.
func parseImportList(lines [][]byte, f observe.File, spec lang.CallSyntax) ([]importEntry, map[int]bool, []observe.Observation) {
	var entries []importEntry
	var obs []observe.Observation
	skip := map[int]bool{}
	for n := 0; n < len(lines); n++ {
		trimmed := strings.TrimSpace(string(lines[n]))
		if strings.HasPrefix(trimmed, "module ") {
			skip[n] = true
			continue
		}
		matchedPrefix := ""
		for _, prefix := range spec.ImportPrefixes {
			if strings.HasPrefix(trimmed, prefix) {
				matchedPrefix = prefix
				break
			}
		}
		if matchedPrefix == "" {
			continue
		}
		startLine := n
		skip[n] = true
		var sb strings.Builder
		sb.WriteString(trimmed)
		depth := parenBalance(trimmed)
		for n+1 < len(lines) {
			nextRaw := string(lines[n+1])
			nextTrim := strings.TrimSpace(nextRaw)
			if nextTrim == "" {
				break
			}
			cont := depth > 0 || ((nextRaw[0] == ' ' || nextRaw[0] == '\t') &&
				(strings.HasPrefix(nextTrim, "(") || strings.HasPrefix(nextTrim, "hiding") ||
					strings.HasPrefix(nextTrim, "as ") || strings.HasPrefix(nextTrim, ",")))
			if !cont {
				break
			}
			n++
			skip[n] = true
			sb.WriteByte(' ')
			sb.WriteString(nextTrim)
			depth += parenBalance(nextTrim)
		}
		stmt := sb.String()
		entry, ok := parseImportStmt(stmt[len(matchedPrefix):])
		if !ok {
			continue
		}
		entries = append(entries, entry)
		o := f.New(observe.KindImport, startLine+1, 1)
		o.Symbol = entry.module
		if entry.hasAlias {
			o.Value = entry.alias
		}
		o.Raw = observe.ClipRaw(stmt)
		obs = append(obs, o)
	}
	return entries, skip, obs
}

func parenBalance(s string) int {
	bal := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			bal++
		case ')':
			bal--
		}
	}
	return bal
}

func parseImportStmt(rest string) (importEntry, bool) {
	var e importEntry
	s := strings.TrimSpace(rest)
	if strings.HasPrefix(s, "qualified ") || strings.HasPrefix(s, "qualified\t") {
		e.qualified = true
		s = strings.TrimSpace(s[len("qualified"):])
	}
	end := 0
	for end < len(s) && (isIdentPart(s[end], true) || s[end] == '.') {
		end++
	}
	if end == 0 {
		return e, false
	}
	e.module = s[:end]
	s = strings.TrimSpace(s[end:])
	if strings.HasPrefix(s, "as ") || strings.HasPrefix(s, "as\t") {
		s = strings.TrimSpace(s[len("as"):])
		aend := 0
		for aend < len(s) && (isIdentPart(s[aend], true) || s[aend] == '.') {
			aend++
		}
		if aend > 0 {
			e.alias = s[:aend]
			e.hasAlias = true
			s = strings.TrimSpace(s[aend:])
		}
	}
	if strings.HasPrefix(s, "hiding ") || strings.HasPrefix(s, "hiding\t") || strings.HasPrefix(s, "hiding(") {
		e.hiding = true
		s = strings.TrimSpace(s[len("hiding"):])
	}
	if open := strings.IndexByte(s, '('); open >= 0 {
		if close := strings.LastIndexByte(s, ')'); close > open {
			e.hasList = true
			e.items = parseExportItems(s[open+1 : close])
		}
	}
	return e, true
}

func parseExportItems(list string) map[string]bool {
	items := map[string]bool{}
	depth := 0
	var cur strings.Builder
	flush := func() {
		tok := strings.TrimSpace(cur.String())
		cur.Reset()
		if tok == "" {
			return
		}
		if idx := strings.IndexByte(tok, '('); idx > 0 {
			tok = strings.TrimSpace(tok[:idx])
		}
		tok = strings.TrimPrefix(tok, "pattern ")
		tok = strings.TrimPrefix(tok, "type ")
		tok = strings.TrimSpace(tok)
		if tok != "" {
			items[tok] = true
		}
	}
	for i := 0; i < len(list); i++ {
		c := list[i]
		switch {
		case c == '(':
			depth++
			cur.WriteByte(c)
		case c == ')':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(c)
		case c == ',' && depth == 0:
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return items
}

func (e importEntry) allows(name string) bool {
	if !e.hasList {
		return true
	}
	if e.hiding {
		return !e.items[name]
	}
	return e.items[name]
}

func resolveReference(rawName string, imports []importEntry, shadowed map[string]bool, refs map[string]string) (string, bool) {
	if dot := strings.LastIndexByte(rawName, '.'); dot > 0 {
		qual, member := rawName[:dot], rawName[dot+1:]
		for _, imp := range imports {
			matchQual := (imp.hasAlias && imp.alias == qual) || (!imp.hasAlias && imp.module == qual)
			if !matchQual || !imp.allows(member) {
				continue
			}
			cand := imp.module + "." + member
			if _, ok := refs[cand]; ok {
				return cand, true
			}
		}
		return "", false
	}
	if shadowed[rawName] {
		return "", false
	}
	for _, imp := range imports {
		if imp.qualified || !imp.allows(rawName) {
			continue
		}
		cand := imp.module + "." + rawName
		if _, ok := refs[cand]; ok {
			return cand, true
		}
	}
	return "", false
}

func extractPrefixArg0(line []byte, argAt, lineNo int) []observe.Arg {
	for argAt < len(line) && (line[argAt] == ' ' || line[argAt] == '\t') {
		argAt++
	}
	if argAt < len(line) && (line[argAt] == '"' || line[argAt] == '\'') {
		q := line[argAt]
		end := argAt + 1
		for end < len(line) && line[end] != q {
			if line[end] == '\\' && end+1 < len(line) {
				end++
			}
			end++
		}
		if end < len(line) {
			return []observe.Arg{{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: string(line[argAt+1 : end]), Line: lineNo}}
		}
	}
	return nil
}

func extractCallArgs(lines [][]byte, startLine, startCol int, fLang string, spec lang.CallSyntax) ([]observe.Arg, int, bool) {
	cs := commentRules(fLang, spec)
	var args []observe.Arg
	var cur strings.Builder
	argLine := startLine + 1
	hasToken := false
	parenDepth, bracketDepth, braceDepth := 1, 0, 0
	blockDepth := 0
	curStart, curEnd, nested := cs.blockStart, cs.blockEnd, cs.nested

	flush := func() {
		tok := strings.TrimSpace(cur.String())
		cur.Reset()
		hasToken = false
		if tok == "" {
			return
		}
		args = append(args, classifyArg(tok, argLine, spec))
	}

	col := startCol
	for ln := startLine; ln < len(lines); ln++ {
		line := lines[ln]
		for i := col; i < len(line); {
			if blockDepth > 0 {
				if nested && curStart != "" && has(line, i, curStart) {
					blockDepth++
					i += len(curStart)
					continue
				}
				if curEnd != "" && has(line, i, curEnd) {
					blockDepth--
					i += len(curEnd)
					if blockDepth == 0 {
						curStart, curEnd, nested = cs.blockStart, cs.blockEnd, cs.nested
					}
					continue
				}
				i++
				continue
			}
			if cs.bracketBlocks && has(line, i, "--[[") {
				curStart, curEnd, nested, blockDepth = "", "]]", false, 1
				i += 4
				continue
			}
			if cs.bracketBlocks && has(line, i, "[[") {
				curStart, curEnd, nested, blockDepth = "", "]]", false, 1
				i += 2
				continue
			}
			if cs.blockStart != "" && cs.blockEnd != "" && has(line, i, cs.blockStart) {
				curStart, curEnd, nested, blockDepth = cs.blockStart, cs.blockEnd, cs.nested, 1
				i += len(cs.blockStart)
				continue
			}
			if matchLineComment(cs.lineComments, line, i) {
				break
			}
			ch := line[i]
			if ch == '"' || ch == '\'' || ch == '`' {
				if !hasToken {
					argLine = ln + 1
					hasToken = true
				}
				end := scanQuotedEnd(line, i, ch, spec.CaseInsensitive)
				cur.Write(line[i:end])
				i = end
				continue
			}
			switch ch {
			case '(':
				parenDepth++
			case ')':
				parenDepth--
				if parenDepth == 0 {
					flush()
					return args, i, ln == startLine
				}
			case '[':
				bracketDepth++
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				}
			case '{':
				braceDepth++
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
			case ',':
				if parenDepth == 1 && bracketDepth == 0 && braceDepth == 0 {
					flush()
					argLine = ln + 1
					i++
					continue
				}
			}
			if !hasToken && ch != ' ' && ch != '\t' && ch != '\r' {
				argLine = ln + 1
				hasToken = true
			}
			cur.WriteByte(ch)
			i++
		}
		if hasToken {
			cur.WriteByte(' ')
		}
		col = 0
	}
	return args, 0, false
}

func classifyArg(tok string, line int, spec lang.CallSyntax) observe.Arg {
	if s, ok := unquoteSingleLiteral(tok, spec.CaseInsensitive); ok {
		return observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: s, Line: line}
	}
	if isNumberLit(tok) {
		return observe.Arg{Kind: observe.ArgLiteral, LitType: observe.LitNumber, Value: tok, Line: line}
	}
	if isIdentChain(tok, spec) {
		return observe.Arg{Kind: observe.ArgIdentifier, Value: tok, Line: line}
	}
	return observe.Arg{Kind: observe.ArgExpression, Value: observe.ClipRaw(tok), Line: line}
}

func unquoteSingleLiteral(tok string, sqlDoubled bool) (string, bool) {
	if len(tok) < 2 || (tok[0] != '\'' && tok[0] != '"') {
		return "", false
	}
	q := tok[0]
	end := scanQuotedEnd([]byte(tok), 0, q, sqlDoubled)
	if end != len(tok) || tok[len(tok)-1] != q {
		return "", false
	}
	inner := tok[1 : len(tok)-1]
	if sqlDoubled && q == '\'' {
		inner = strings.ReplaceAll(inner, "''", "'")
	}
	return inner, true
}

func isNumberLit(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if len(s) <= 2 {
			return false
		}
		for i := 2; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '_') {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func isIdentChain(s string, spec lang.CallSyntax) bool {
	b := []byte(s)
	if len(b) == 0 || !identStart(b[0]) {
		return false
	}
	return readIdentChain(b, 0, spec) == len(b)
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
