// Package lang holds static language facts (extensions, kinds, observation
// vocabularies, and partial-coverage reasons).
package lang

import (
	"sort"
	"strings"
)

// File kinds, matching walk.Kind*.
const (
	KindSource   = "source"
	KindManifest = "manifest"
	KindConfig   = "config"
	KindKey      = "key"
	KindDoc      = "doc"
	KindOther    = "other"
	KindAsset    = "asset"
)

// Lang describes a known language id.
type Lang struct {
	ID            string
	Kind          string
	Exts          []string
	ObsLang       string
	Coverage      string
	Binding       bool   // non-source row allowed in binding data
	Reader        string // shared reader vocabulary, if different from the ID
	BinaryKey     string // "sequence" for DER-like content, "always" for keystores
	KeyFormat     bool   // use the ID as the keystore fallback format
	RawKeystore   bool   // parse a keystore without a magic header
	KeystoreMagic uint32 // content signature of a JKS-family keystore
	ConfigReads   []ConfigReadForm
	FileNames     []string
	NamePrefixes  []string
	NameSuffixes  []string
	Syntax        Syntax
	Calls         CallSyntax
	Imports       Imports
	Resolve       Resolve
}

// ConfigReadForm describes a complete expression that reads a literal key.
// Capture groups 1/2 hold the key and 3/4 hold an optional default.
type ConfigReadForm struct {
	Pattern string
	Kind    string
}

// StatementCall matches a non-parenthesized keyword statement on comment/string-stripped
// code and emits a call observation. Capture group 1 (if present) becomes arg 0.
type StatementCall struct {
	Symbol  string
	Pattern string
}

// CallSyntax describes the small call and import grammar used by the lexical
// reader. Empty keeps its original dotted-call-only behaviour.
type CallSyntax struct {
	BindingLang         string          // binding vocabulary after the lexical reader returns
	Separators          []string        // separators between callee parts, normalised to dots
	Constructors        []string        // keywords before a type constructor
	BracketType         bool            // [Type]::method() static calls
	PrefixCall          bool            // (Type/method arg) calls
	ImportPrefixes      []string        // leading statement text, followed by a path
	GroupedImports      []string        // s-expression import heads with [package Class] groups
	RequireImport       bool            // emit calls only when their type is imported
	QualifyImport       bool            // prepend an imported class path to short calls
	LineComments        []string        // line comments for this lexical grammar
	NoSlashComments     bool            // slash comments are not recognised
	BlockCommentStart   string          // block comment opener when not C-style /* (e.g. "/*" or "{-")
	BlockCommentEnd     string          // block comment closer (e.g. "*/" or "-}")
	NestedBlockComments bool            // block comments may nest (e.g. Haskell {- -})
	CaseInsensitive     bool            // call symbols and shadow names match case-insensitively
	BareCalls           bool            // emit bare (unqualified) calls even without RequireImport
	ShadowPatterns      []string        // RE2 patterns whose capture group(s) name locally shadowed symbols
	StatementCalls      []StatementCall // non-parenthesized keyword statements mapped to call observations
	ImportListSyntax    bool            // qualified/as/hiding/(...) import list syntax
	IdentApostrophe     bool            // apostrophe ' is valid inside identifiers after start
	SoleReader          bool            // the call-syntax reader is the only call reader; skip the generic dotted pass
	ModuleAtomPrefix    string          // required punctuation before a qualified module atom (":" in Elixir)
	ModuleDecl          []string        // same-file module declarations that shadow the qualifier
	AtomArgs            string          // "lower" or "colon": atom literal spelling in arguments
	TupleHeadNumber     bool            // a numeric first member of a tuple is a numeric argument
}

// Syntax are the lexical and syntactic facts of a language used by the readers.
// The zero value represents a C-like language with // and /* comments and no
// special string interpolation, prefix, or parameter syntax rules.
type Syntax struct {
	// NoSlashComments: // and /* ... */ are not comment delimiters (Ruby, Lua,
	// Perl, PowerShell, SQL, Haskell, Elixir).
	NoSlashComments bool
	// HashComment: # starts a line comment in C-family lexing (PHP, Ruby).
	HashComment bool
	// HashBraceInterp: #{...} is interpolation inside double-quoted strings,
	// and # followed by { is not a comment (Ruby).
	HashBraceInterp bool
	// CharRawPrefix: L, u, U, u8 before ' or " are encoding prefixes dropped
	// before lexing the literal (C, C++).
	CharRawPrefix bool
	// ScalaInterpPrefix: s, f, raw before " start interpolated/raw strings (Scala).
	ScalaInterpPrefix bool
	// RustLifetime: ' followed by an identifier that is not a single-char
	// literal is a lifetime punctuation token rather than a char literal (Rust).
	RustLifetime bool
	// TripleQuote: """ opens and closes a triple-quoted string literal
	// (Kotlin, Scala, Groovy).
	TripleQuote bool
	// DollarBraceInDouble: ${...} interpolates inside double-quoted strings
	// (Kotlin, Groovy).
	DollarBraceInDouble bool
	// PHPInterp: {$...} and ${...} interpolate inside double-quoted strings (PHP).
	PHPInterp bool
	// DollarVarInDouble: bare $name inside double-quoted strings marks the
	// string as interpolated (Kotlin, Groovy, PHP).
	DollarVarInDouble bool
	// DotAssign: .= is a compound assignment operator (PHP).
	DotAssign bool
	// StaticDef: static before a function definition marks file-local linkage
	// (C, C++).
	StaticDef bool
	// DollarParam: function parameters are $name or ...$name (PHP).
	DollarParam bool
	// RefMutParam: leading & or mut modifiers are stripped before the parameter
	// name (Rust).
	RefMutParam bool
	// TrailingLambda: an identifier followed by a short { ... } block with a
	// parameter list is read as a trailing-lambda call (Kotlin).
	TrailingLambda bool
	// BracketBlockComments: --[[ ... ]] and [[ ... ]] are block comments (Lua).
	BracketBlockComments bool
	// LineComments lists the line-comment prefixes for the lexical reader.
	// Empty means the default ("//").
	LineComments []string
	// HCLBlockExts lists file extensions that should be parsed for HCL block
	// headers when read by the config reader (".tf", ".hcl" for "config").
	HCLBlockExts []string
	// IndentBlocks: function bodies are delimited by indentation rather than
	// braces (Python).
	IndentBlocks bool
	// HashTripleSingle: # starts a line comment instead of // and /* ... */,
	// and ''' opens and closes a triple-single-quoted string literal (Python).
	HashTripleSingle bool
	// BacktickString: backticks delimit raw/template string literals
	// (Go, JavaScript, TypeScript).
	BacktickString bool
	// DigitSeparator: single quote between hex digits is a numeric separator
	// (C, C++).
	DigitSeparator bool
	// VerbatimAt: @"..." starts a multi-line verbatim string literal without
	// backslash escapes (C#).
	VerbatimAt bool
	// Preprocessor: # directives and multi-line #define macros are handled
	// outside brace blocks (C, C++).
	Preprocessor bool
}

// Imports are the facts about how a language writes imports.
type Imports struct {
	// MajorSuffix: an import path may end in a major-version element ("/v2")
	// that is not the name the import binds (Go modules).
	MajorSuffix bool
	// DeclValue is the Value of an observation that declares a module instead
	// of importing a name (Rust "mod name;").
	DeclValue string
	// Implicit are the packages the language imports without saying so.
	Implicit []string
	// ModulePrefix is a scheme written before a module name that is not part
	// of it ("node:crypto" is the module "crypto").
	ModulePrefix string
	// Gated: a qualified name is trusted only when an import of the file
	// covers it (otherwise it may be a local name that merely looks the same).
	Gated bool
	// UsingOpensNamespace: an import directive makes the names below it
	// usable unqualified (C# using).
	UsingOpensNamespace bool
	// RelativeDots: an import may start with dots and then names a module
	// relative to the importing file (Python "from .m import x").
	RelativeDots bool
	// PathSep is a path separator besides "." and "/" (Rust "::"); it also
	// spells the wildcard import ("a::*").
	PathSep string
}

// LinkMode says how a file of the language names the other files whose
// constants it can see.
type LinkMode int

const (
	// LinkNone: only imports (and the scope rules) connect files.
	LinkNone LinkMode = iota
	// LinkRelativeModule: an import of a relative module path ("./m"); the
	// file is found by trying the usual extensions and an index file.
	LinkRelativeModule
	// LinkQuotedInclude: an include written with quotes names a file.
	LinkQuotedInclude
	// LinkRequireRelative: a relative require names a file; ".rb" is implied.
	LinkRequireRelative
	// LinkRequire: a require or include statement names a file.
	LinkRequire
	// LinkModDecl: a module declaration and a qualified path name a file.
	LinkModDecl
)

// ScopeMode says which constants are visible without an import.
type ScopeMode int

const (
	// ScopeNone: none.
	ScopeNone ScopeMode = iota
	// ScopeSameDirBare: a bare name in the same directory (Go package).
	ScopeSameDirBare
	// ScopeSameDirType: a Type.NAME written in full, same directory (Java package).
	ScopeSameDirType
	// ScopeTypeQualified: a Type.NAME written in full, any directory (C#).
	ScopeTypeQualified
)

// Resolve are the facts the cross-file resolver needs about a language.
type Resolve struct {
	// ConstGroup lists the languages whose constants are looked up together
	// (a header is shared by C and C++); empty means the language alone.
	ConstGroup []string
	// Link is how a file names the files it takes constants from.
	Link LinkMode
	// WholeFile: a link brings every constant of the file, whatever name is
	// looked up.
	WholeFile bool
	// Reexports: a name can be re-exported through another module and the
	// chain is followed (Python).
	Reexports bool
	// QualByDir: a qualified constant name matches through the directory of
	// the package that defines it (Go).
	QualByDir bool
	// Scope is what is visible without an import.
	Scope ScopeMode
	// ModulePath is how a definition's qualified name is built.
	ModulePath ModulePathMode
	// ModuleExts are the extensions tried when a relative module path names a
	// file without one.
	ModuleExts []string
	// Def is how a call symbol is matched to definitions in the repository.
	Def DefMode
	// SelfReceivers are the receiver names that mean "the current object"
	// (self, cls, this).
	SelfReceivers []string
	// Bare says how a call without a dot is matched under Def == DefQualified.
	Bare BareMode
	// SelfPrefix is written before a method of the current object that needs
	// no receiver name ("self." in Ruby); it is dropped before matching.
	SelfPrefix string
	// Overloads: methods of one name are told apart by their argument count.
	Overloads bool
	// SelfParam: the current object is the first parameter of a method
	// (Python self, cls).
	SelfParam bool
	// FlowSupported: variable values are followed to a call (the languages
	// whose readers report assignments and scopes well enough).
	FlowSupported bool
	// ClassFieldFlow: a name not declared in the function is a field of the
	// class and every method that sets it is a source of its value.
	ClassFieldFlow bool
	// ModuleLevelFlow: a name not assigned in a function is a module-level
	// variable, followed when no function ever assigns it.
	ModuleLevelFlow bool
	// KeepUnreadableConsts: a constant whose value cannot be read is still
	// recorded, because a second definition of the name makes the first
	// uncertain.
	KeepUnreadableConsts bool
}

// ModulePathMode says how the qualified name of a definition is built.
type ModulePathMode int

const (
	// ModulePathNone: definitions have no qualified name.
	ModulePathNone ModulePathMode = iota
	// ModulePathFileDotted: the path of the file, dotted (Python).
	ModulePathFileDotted
	// ModulePathDirDotted: the directory of the file, dotted (Java package).
	ModulePathDirDotted
	// ModulePathTypeOnly: the type and the name only (C# namespaces are not tracked).
	ModulePathTypeOnly
)

// DefMode is how a call symbol is matched to a definition.
type DefMode int

const (
	// DefNone: no cross-file matching.
	DefNone DefMode = iota
	// DefQualified: by the qualified name, whole segments only.
	DefQualified
	// DefPackageDir: by package directory and module path (Go).
	DefPackageDir
	// DefRelativeModule: a relative module path names the file (JS, TS).
	DefRelativeModule
	// DefFileOrUnique: the file itself, else the one non-static definition (C, C++).
	DefFileOrUnique
	// DefSameFile: only the file itself.
	DefSameFile
)

// BareMode says how a call written without a dot is matched.
type BareMode int

const (
	// BareClassMember: a method of this class or an outer class, or a
	// top-level function of the class's file (Java and the JVM languages).
	BareClassMember BareMode = iota
	// BareFunctionInFile: a function of the same file that is not a method (Python).
	BareFunctionInFile
)

var byID, byExt, allIDs, srcIDs = build()

// build indexes the table once, at package initialisation.
func build() (map[string]Lang, map[string]string, []string, []string) {
	byID := make(map[string]Lang, len(table))
	byExt := make(map[string]string)
	allIDs := make([]string, 0, len(table))
	var srcIDs []string
	for _, l := range table {
		byID[l.ID] = l
		allIDs = append(allIDs, l.ID)
		if l.Kind == KindSource {
			srcIDs = append(srcIDs, l.ID)
		}
		for _, ext := range l.Exts {
			byExt[ext] = l.ID
		}
	}
	sort.Strings(allIDs)
	sort.Strings(srcIDs)
	return byID, byExt, allIDs, srcIDs
}

// Get returns the descriptor for id, or a Lang with only ID set if unknown.
func Get(id string) Lang {
	l, ok := byID[id]
	if !ok {
		return Lang{ID: id}
	}
	if len(l.Exts) > 0 {
		exts := make([]string, len(l.Exts))
		copy(exts, l.Exts)
		l.Exts = exts
	}
	return l
}

// SyntaxFacts returns the syntax facts of id (the zero value if unknown). It does not allocate.
func SyntaxFacts(id string) Syntax { return byID[id].Syntax }

// ImportFacts returns the import facts of id (the zero value if unknown). It does not allocate.
func ImportFacts(id string) Imports { return byID[id].Imports }

// ResolveFacts returns the resolver facts of id (the zero value if unknown). It does not allocate.
func ResolveFacts(id string) Resolve { return byID[id].Resolve }

// ByExt returns the language id for a lower-case extension (with leading dot).
func ByExt(ext string) (id string, ok bool) {
	id, ok = byExt[ext]
	return id, ok
}

// Kind returns the file kind for id, or "" if id has no classified kind.
func Kind(id string) string {
	return byID[id].Kind
}

// Reader returns the shared reader vocabulary, or the language ID itself.
func Reader(id string) string {
	if r := byID[id].Reader; r != "" {
		return r
	}
	return id
}

// KeyMagic returns the format named by a known keystore signature.
func KeyMagic(magic uint32) string {
	for _, l := range table {
		if l.KeystoreMagic != 0 && l.KeystoreMagic == magic {
			return l.ID
		}
	}
	return ""
}

// ManifestKind returns the language id for a lower-case manifest base name.
func ManifestKind(name string) (id string, ok bool) {
	id, ok = manifestByName[name]
	return id, ok
}

// ByFileName returns a language with a configured exact name, prefix, or suffix.
func ByFileName(name string) (string, bool) {
	for _, l := range table {
		for _, n := range l.FileNames {
			if name == n {
				return l.ID, true
			}
		}
		for _, p := range l.NamePrefixes {
			if strings.HasPrefix(name, p) {
				return l.ID, true
			}
		}
		for _, p := range l.NameSuffixes {
			if strings.HasSuffix(name, p) {
				return l.ID, true
			}
		}
	}
	return "", false
}

// SourceLanguages returns all source-kind language ids in sorted order.
func SourceLanguages() []string {
	out := make([]string, len(srcIDs))
	copy(out, srcIDs)
	return out
}

// IDs returns all known language ids in sorted order.
func IDs() []string {
	out := make([]string, len(allIDs))
	copy(out, allIDs)
	return out
}
