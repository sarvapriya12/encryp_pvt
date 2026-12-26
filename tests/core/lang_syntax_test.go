package core_test

import (
	"reflect"
	"testing"

	"encrypinv/internal/core/lang"
)

// TestLangSyntaxFacts pins the per-language syntax facts as they were when they
// were written as `lang ==` / `switch lang` branches in cfamily, jvmlike,
// lexical, and config. Languages not listed must have the zero value.
func TestLangSyntaxFacts(t *testing.T) {
	t.Parallel()

	// Old conditions pinned from:
	//   cfamily/lex.go:76,82:      lang != "ruby" (// and /* comments)
	//   cfamily/lex.go:94:         (lang == "php" || lang == "ruby") && c == '#' && !(lang == "ruby" && ...)
	//   cfamily/lex.go:108:        (lang == "c" || lang == "cpp") && (L/u/U/u8 prefix)
	//   cfamily/lex.go:115:        lang == "scala" (s/f/raw prefix)
	//   cfamily/lex.go:134:        lang == "rust" ('a lifetime)
	//   cfamily/lex.go:141:        (lang == "kotlin" || lang == "scala" || lang == "groovy") && """
	//   cfamily/lex.go:142:        (lang == "kotlin" || lang == "groovy") && q == '"' (${...})
	//   cfamily/lex.go:143:        lang == "ruby" && q == '"' (#{...})
	//   cfamily/lex.go:144:        lang == "php" && q == '"' ({$...} / ${...})
	//   cfamily/lex.go:162:        (lang == "kotlin" || lang == "groovy" || lang == "php") && q == '"' && b[i] == '$'
	//   cfamily/assign.go:77:      c == '.' && lang == "php"
	//   cfamily/source.go:467:     (s.File.Lang == "c" || s.File.Lang == "cpp") && txt == "static"
	//   cfamily/source.go:602:     s.File.Lang == "php" ($param)
	//   cfamily/source.go:617:     s.File.Lang == "rust" (& / mut param)
	//   jvmlike/reader.go:88:      f.Lang == "kotlin" (trailing lambdas)
	//   lexical/reader.go:57,62:   f.Lang == "lua" (--[[ and [[ block comments)
	//   lexical/reader.go:141:     case "lua", "ruby", "perl", "powershell", "sql", "haskell", "elixir": NoSlashComments
	//   lexical/reader.go:150-158: lineComment: "--" (lua, sql, haskell), "#" (ruby, perl, powershell, elixir), "'" (vb), default "//"
	//   config/reader.go:50:       f.Lang == "config" && (path.Ext(f.Path) == ".tf" || path.Ext(f.Path) == ".hcl")
	//   constructs/source.go:48:   lang == "python" (IndentBlocks)
	//   constructs/source.go:85:   lang == "python" (HashTripleSingle)
	//   constructs/source.go:105:  lang == "go" || lang == "javascript" || lang == "typescript" (BacktickString)
	//   constructs/source.go:107:  lang == "c" || lang == "cpp" (DigitSeparator)
	//   constructs/source.go:110:  lang == "rust" (RustLifetime)
	//   constructs/source.go:120:  lang == "csharp" (VerbatimAt)
	//   constructs/source.go:214,272: lang == "c" || lang == "cpp" (Preprocessor)
	want := map[string]lang.Syntax{
		"python":     {IndentBlocks: true, HashTripleSingle: true},
		"go":         {BacktickString: true},
		"javascript": {BacktickString: true},
		"typescript": {BacktickString: true},
		"csharp":     {VerbatimAt: true},
		"c":          {CharRawPrefix: true, StaticDef: true, DigitSeparator: true, Preprocessor: true},
		"cpp":        {CharRawPrefix: true, StaticDef: true, DigitSeparator: true, Preprocessor: true},
		"rust":       {RustLifetime: true, RefMutParam: true},
		"kotlin":     {TripleQuote: true, DollarBraceInDouble: true, DollarVarInDouble: true, TrailingLambda: true},
		"scala":      {ScalaInterpPrefix: true, TripleQuote: true},
		"groovy":     {TripleQuote: true, DollarBraceInDouble: true, DollarVarInDouble: true},
		"ruby":       {NoSlashComments: true, HashComment: true, HashBraceInterp: true, LineComments: []string{"#"}},
		"php":        {HashComment: true, PHPInterp: true, DollarVarInDouble: true, DotAssign: true, DollarParam: true},
		"lua":        {NoSlashComments: true, BracketBlockComments: true, LineComments: []string{"--"}},
		"sql":        {NoSlashComments: true, LineComments: []string{"--"}},
		"haskell":    {NoSlashComments: true, LineComments: []string{"--"}},
		"perl":       {NoSlashComments: true, LineComments: []string{"#"}},
		"powershell": {NoSlashComments: true, LineComments: []string{"#"}},
		"elixir":     {NoSlashComments: true, LineComments: []string{"#"}},
		"vb":         {LineComments: []string{"'"}},
		"config":     {HCLBlockExts: []string{".tf", ".hcl"}},
	}

	for _, id := range lang.IDs() {
		got := lang.SyntaxFacts(id)
		if !reflect.DeepEqual(got, want[id]) {
			t.Errorf("%s: SyntaxFacts = %+v, want %+v", id, got, want[id])
		}
	}
	if got := lang.SyntaxFacts("definitely-unknown-id"); !reflect.DeepEqual(got, lang.Syntax{}) {
		t.Errorf("unknown id: SyntaxFacts = %+v, want zero value", got)
	}
}
