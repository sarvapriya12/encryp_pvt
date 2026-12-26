package lang

// jsModuleExts are tried, in this order, when a relative module path names a file without an extension.
var jsModuleExts = []string{".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}

const configString = `(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')`
const configDefault = `(?:\s*,\s*` + configString + `)?`

var pythonConfigReads = []ConfigReadForm{
	{`^os\.environ\[\s*` + configString + `\s*\]$`, "environment"},
	{`^os\.environ\.get\(\s*` + configString + configDefault + `\s*\)$`, "environment"},
	{`^os\.getenv\(\s*` + configString + configDefault + `\s*\)$`, "environment"},
}
var javaConfigReads = []ConfigReadForm{
	{`^System\.getenv\(\s*` + configString + `\s*\)$`, "environment"},
	{`^System\.getProperty\(\s*` + configString + configDefault + `\s*\)$`, "property"},
	{`^[A-Za-z_$][\w$.]*\.getProperty\(\s*` + configString + configDefault + `\s*\)$`, "property"},
}
var goConfigReads = []ConfigReadForm{
	{`^os\.Getenv\(\s*` + configString + `\s*\)$`, "environment"},
	{`^viper\.Get(?:String)?\(\s*` + configString + `\s*\)$`, "property"},
}

var table = []Lang{
	// Source languages
	{ID: "python", Kind: KindSource, ConfigReads: pythonConfigReads, Exts: []string{".py", ".pyw", ".pyi"}, Syntax: Syntax{IndentBlocks: true, HashTripleSingle: true}, Imports: Imports{Gated: true, RelativeDots: true}, Resolve: Resolve{Def: DefQualified, ModulePath: ModulePathFileDotted, SelfReceivers: []string{"self", "cls"}, Bare: BareFunctionInFile, SelfParam: true, FlowSupported: true, ModuleLevelFlow: true, KeepUnreadableConsts: true, Reexports: true}},
	{ID: "java", Kind: KindSource, ConfigReads: javaConfigReads, Exts: []string{".java"}, Imports: Imports{Implicit: []string{"java.lang"}}, Resolve: Resolve{Def: DefQualified, ModulePath: ModulePathDirDotted, SelfReceivers: []string{"this"}, Bare: BareClassMember, Overloads: true, FlowSupported: true, ClassFieldFlow: true, Scope: ScopeSameDirType}},
	{ID: "go", Kind: KindSource, ConfigReads: goConfigReads, Exts: []string{".go"}, Syntax: Syntax{BacktickString: true}, Imports: Imports{MajorSuffix: true, Gated: true}, Resolve: Resolve{Def: DefPackageDir, FlowSupported: true, QualByDir: true, Scope: ScopeSameDirBare}},
	{ID: "c", Kind: KindSource, Exts: []string{".c", ".h"}, Syntax: Syntax{CharRawPrefix: true, StaticDef: true, DigitSeparator: true, Preprocessor: true}, Resolve: Resolve{Def: DefFileOrUnique, FlowSupported: true, ConstGroup: []string{"c", "cpp"}, Link: LinkQuotedInclude, WholeFile: true}},
	{ID: "cpp", Kind: KindSource, Exts: []string{".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".ipp", ".inl"}, Syntax: Syntax{CharRawPrefix: true, StaticDef: true, DigitSeparator: true, Preprocessor: true}, Resolve: Resolve{Def: DefFileOrUnique, FlowSupported: true, ConstGroup: []string{"c", "cpp"}, Link: LinkQuotedInclude, WholeFile: true}},
	{ID: "javascript", Kind: KindSource, Exts: []string{".js", ".mjs", ".cjs", ".jsx"}, Syntax: Syntax{BacktickString: true}, Imports: Imports{ModulePrefix: "node:"}, Resolve: Resolve{Def: DefRelativeModule, ModuleExts: jsModuleExts, FlowSupported: true, ConstGroup: []string{"javascript", "typescript"}, Link: LinkRelativeModule}},
	{ID: "typescript", Kind: KindSource, Exts: []string{".ts", ".mts", ".cts", ".tsx"}, Syntax: Syntax{BacktickString: true}, Imports: Imports{ModulePrefix: "node:"}, Resolve: Resolve{Def: DefRelativeModule, ModuleExts: jsModuleExts, FlowSupported: true, ConstGroup: []string{"javascript", "typescript"}, Link: LinkRelativeModule}},
	{
		ID:       "component",
		Kind:     KindSource,
		Exts:     []string{".svelte", ".vue", ".ftl", ".hbs", ".handlebars", ".ejs", ".erb", ".twig", ".liquid", ".njk", ".mustache"},
		ObsLang:  "typescript",
		Coverage: "embedded-script-only",
	},
	{ID: "rust", Kind: KindSource, Exts: []string{".rs"}, Syntax: Syntax{RustLifetime: true, RefMutParam: true}, Imports: Imports{DeclValue: "mod", PathSep: "::"}, Resolve: Resolve{Def: DefSameFile, FlowSupported: true, Link: LinkModDecl}},
	{ID: "csharp", Kind: KindSource, Exts: []string{".cs"}, Syntax: Syntax{VerbatimAt: true}, Imports: Imports{UsingOpensNamespace: true}, Resolve: Resolve{Def: DefSameFile, ModulePath: ModulePathTypeOnly, FlowSupported: true, Scope: ScopeTypeQualified}},
	{ID: "fsharp", Kind: KindSource, Exts: []string{".fs"}, Calls: CallSyntax{BindingLang: "csharp", Separators: []string{"."}, Constructors: []string{"new"}, ImportPrefixes: []string{"open "}, RequireImport: true}},
	{ID: "vb", Kind: KindSource, Exts: []string{".vb"}, Syntax: Syntax{LineComments: []string{"'"}}, Calls: CallSyntax{BindingLang: "csharp", Separators: []string{"."}, Constructors: []string{"New "}, ImportPrefixes: []string{"Imports "}, RequireImport: true}},
	{ID: "kotlin", Kind: KindSource, Exts: []string{".kt", ".kts"}, ObsLang: "java", Coverage: "token-reader", Syntax: Syntax{TripleQuote: true, DollarBraceInDouble: true, DollarVarInDouble: true, TrailingLambda: true}},
	{ID: "scala", Kind: KindSource, Exts: []string{".scala"}, ObsLang: "java", Coverage: "token-reader", Syntax: Syntax{ScalaInterpPrefix: true, TripleQuote: true}},
	{ID: "swift", Kind: KindSource, Exts: []string{".swift"}, Calls: CallSyntax{Separators: []string{"."}, ImportPrefixes: []string{"import "}, RequireImport: true}},
	{ID: "groovy", Kind: KindSource, Exts: []string{".groovy", ".gradle"}, ObsLang: "java", Coverage: "token-reader", Syntax: Syntax{TripleQuote: true, DollarBraceInDouble: true, DollarVarInDouble: true}},
	{ID: "ruby", Kind: KindSource, Exts: []string{".rb"}, Coverage: "token-reader", Syntax: Syntax{NoSlashComments: true, HashComment: true, HashBraceInterp: true, LineComments: []string{"#"}}, Resolve: Resolve{Def: DefSameFile, SelfPrefix: "self.", FlowSupported: true, Link: LinkRequireRelative, WholeFile: true}},
	{ID: "php", Kind: KindSource, Exts: []string{".php"}, Syntax: Syntax{HashComment: true, PHPInterp: true, DollarVarInDouble: true, DotAssign: true, DollarParam: true}, Resolve: Resolve{Def: DefSameFile, FlowSupported: true, Link: LinkRequire, WholeFile: true}},
	{ID: "perl", Kind: KindSource, Exts: []string{".pl", ".pm"}, Syntax: Syntax{NoSlashComments: true, LineComments: []string{"#"}}, Calls: CallSyntax{Separators: []string{"::", "->", "."}, ImportPrefixes: []string{"use ", "require "}, RequireImport: true, NoSlashComments: true, LineComments: []string{"#"}}},
	{ID: "lua", Kind: KindSource, Exts: []string{".lua"}, Syntax: Syntax{NoSlashComments: true, BracketBlockComments: true, LineComments: []string{"--"}}},
	{ID: "objc", Kind: KindSource},
	{ID: "dart", Kind: KindSource, Exts: []string{".dart"}, Calls: CallSyntax{Separators: []string{"."}, ImportPrefixes: []string{"import "}, RequireImport: true}},
	{ID: "elixir", Kind: KindSource, Exts: []string{".ex", ".exs"}, Syntax: Syntax{NoSlashComments: true, LineComments: []string{"#"}}, Calls: CallSyntax{Separators: []string{"."}, ModuleAtomPrefix: ":", ModuleDecl: []string{"defmodule "}, AtomArgs: "colon", TupleHeadNumber: true, NoSlashComments: true, LineComments: []string{"#"}}},
	{ID: "erlang", Kind: KindSource, Exts: []string{".erl"}, Calls: CallSyntax{Separators: []string{":"}, ModuleDecl: []string{"-module("}, AtomArgs: "lower", TupleHeadNumber: true, NoSlashComments: true, LineComments: []string{"%"}}},
	{ID: "haskell", Kind: KindSource, Exts: []string{".hs"}, Syntax: Syntax{NoSlashComments: true, LineComments: []string{"--"}}, Calls: CallSyntax{
		Separators:          []string{"."},
		ImportPrefixes:      []string{"import "},
		RequireImport:       true,
		LineComments:        []string{"--"},
		NoSlashComments:     true,
		BlockCommentStart:   "{-",
		BlockCommentEnd:     "-}",
		NestedBlockComments: true,
		ImportListSyntax:    true,
		IdentApostrophe:     true,
		ShadowPatterns: []string{
			`(?m)^\s*(?:data|newtype|type|class|pattern)\s+([A-Z][\w']*)`,
			`(?m)^\s*(?:data|newtype)\s+[A-Z][\w']*(?:\s+[a-z_][\w']*)*\s*=\s*([A-Z][\w']*)`,
		},
	}},
	{ID: "clojure", Kind: KindSource, Exts: []string{".clj"}, Calls: CallSyntax{BindingLang: "java", Separators: []string{"/", "."}, PrefixCall: true, GroupedImports: []string{"import", ":import", "require"}, RequireImport: true, QualifyImport: true, LineComments: []string{";"}, NoSlashComments: true}},
	{ID: "shell", Kind: KindSource, Exts: []string{".sh", ".bash", ".zsh"}},
	{ID: "powershell", Kind: KindSource, Exts: []string{".ps1", ".psm1"}, Syntax: Syntax{NoSlashComments: true, LineComments: []string{"#"}}, Calls: CallSyntax{BindingLang: "csharp", Separators: []string{"]::", "::", "."}, BracketType: true, ImportPrefixes: []string{"using namespace ", "Import-Module "}, RequireImport: true}},
	{ID: "batch", Kind: KindSource, Exts: []string{".bat", ".cmd"}},
	{ID: "sql", Kind: KindSource, Exts: []string{".sql"}, Syntax: Syntax{NoSlashComments: true, LineComments: []string{"--"}}, Calls: CallSyntax{
		SoleReader:        true,
		Separators:        []string{"."},
		LineComments:      []string{"--"},
		NoSlashComments:   true,
		BlockCommentStart: "/*",
		BlockCommentEnd:   "*/",
		CaseInsensitive:   true,
		BareCalls:         true,
		ShadowPatterns:    []string{`(?i)\bcreate\s+(?:or\s+replace\s+)?function\s+"?([A-Za-z_$][\w$.]*)"?`},
		StatementCalls:    []StatementCall{{Symbol: "create.symmetric.key", Pattern: `(?is)\bcreate\s+symmetric\s+key\b[^;]*?\bwith\b[^;]*?\balgorithm\s*=\s*([A-Za-z_@][A-Za-z0-9_]*)`}},
	}},
	{ID: "html", Kind: KindSource, Exts: []string{".html", ".htm"}, ObsLang: "typescript", Coverage: "embedded-script-only"},

	// Unclassified-kind extension languages
	{ID: "css", Exts: []string{".css"}},
	{ID: "jsonl", Exts: []string{".jsonl", ".ndjson"}},
	{ID: "csv", Exts: []string{".csv"}},

	// Configuration formats
	{ID: "json", Kind: KindConfig, Exts: []string{".json", ".jsonc", ".json5"}},
	{ID: "yaml", Kind: KindConfig, Exts: []string{".yaml", ".yml"}},
	{ID: "toml", Kind: KindConfig, Exts: []string{".toml"}},
	{ID: "ini", Kind: KindConfig, Exts: []string{".ini", ".cfg"}},
	{ID: "conf", Kind: KindConfig, Exts: []string{".conf", ".cnf"}},
	{ID: "properties", Kind: KindConfig, Exts: []string{".properties"}},
	{ID: "xml", Kind: KindConfig, Exts: []string{".xml", ".config"}},
	{ID: "env", Kind: KindConfig, Exts: []string{".env"}},
	{ID: "hcl", Kind: KindConfig, Exts: []string{".tf", ".hcl"}, Coverage: "hcl-structure-limited"},
	{ID: "nginx", Kind: KindConfig},
	{ID: "apache", Kind: KindConfig},
	{ID: "ssh-config", Kind: KindConfig},
	{ID: "dockerfile", Kind: KindConfig, FileNames: []string{"dockerfile"}, NamePrefixes: []string{"dockerfile."}, NameSuffixes: []string{".dockerfile"}},
	{ID: "manifest", Reader: "manifest"},
	{ID: "config", Reader: "config", Binding: true, Syntax: Syntax{HCLBlockExts: []string{".tf", ".hcl"}}},

	// Documents
	{ID: "markdown", Kind: KindDoc, Exts: []string{".md", ".markdown"}},
	{ID: "rst", Kind: KindDoc, Exts: []string{".rst"}},
	{ID: "asciidoc", Kind: KindDoc, Exts: []string{".adoc"}},
	{ID: "text", Kind: KindDoc, Exts: []string{".txt"}},

	// Keys, certificates, keystores
	{ID: "pem", Kind: KindKey, Reader: "pem", BinaryKey: "sequence", Exts: []string{".pem", ".crt", ".cer", ".key", ".csr", ".p8"}},
	{ID: "der", Kind: KindKey, Reader: "pem", BinaryKey: "sequence", Exts: []string{".der"}},
	{ID: "pkcs12", Kind: KindKey, BinaryKey: "always", KeyFormat: true, Exts: []string{".p12", ".pfx"}},
	{ID: "jks", Kind: KindKey, BinaryKey: "always", KeyFormat: true, KeystoreMagic: 0xfeedfeed, Exts: []string{".jks", ".keystore", ".truststore"}},
	{ID: "jceks", Kind: KindKey, BinaryKey: "always", KeyFormat: true, KeystoreMagic: 0xcececece, Exts: []string{".jceks"}},
	{ID: "bks", Kind: KindKey, BinaryKey: "always", KeyFormat: true, RawKeystore: true, Exts: []string{".bks"}},
	{ID: "pgp", Kind: KindKey, Exts: []string{".asc", ".gpg"}},
	{ID: "ssh-key", Kind: KindKey},

	// Manifest-only languages
	{ID: "yarn-lock"},
	{ID: "gomod"},
	{ID: "gosum"},
	{ID: "cmake"},
	{ID: "conan"},
	{ID: "requirements"},
}

// manifestByName maps a lower-case base name to the language of that manifest.
var manifestByName = map[string]string{
	"package.json": "json", "package-lock.json": "json", "npm-shrinkwrap.json": "json",
	"composer.json": "json", "composer.lock": "json", "vcpkg.json": "json", "pipfile.lock": "json",
	"yarn.lock": "yarn-lock", "pnpm-lock.yaml": "yaml", "pubspec.yaml": "yaml", "pubspec.lock": "yaml",
	"go.mod": "gomod", "go.sum": "gosum", "go.work": "gomod",
	"cargo.toml": "toml", "cargo.lock": "toml", "pyproject.toml": "toml", "poetry.lock": "toml", "pipfile": "toml",
	"setup.cfg": "ini",
	"pom.xml":   "xml", "packages.config": "xml", "directory.packages.props": "xml", "directory.build.props": "xml",
	"build.gradle": "groovy", "settings.gradle": "groovy", "build.gradle.kts": "kotlin", "settings.gradle.kts": "kotlin",
	"gemfile": "ruby", "gemfile.lock": "ruby", "podfile": "ruby", "podfile.lock": "yaml",
	"package.swift": "swift", "build.sbt": "scala",
	"cmakelists.txt": "cmake", "conanfile.txt": "conan", "conanfile.py": "python",
	"requirements.txt": "requirements", "constraints.txt": "requirements", "requirements.in": "requirements",
}
