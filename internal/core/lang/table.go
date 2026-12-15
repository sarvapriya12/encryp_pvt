package lang

var table = []Lang{
	// Source languages
	{ID: "python", Kind: KindSource, Exts: []string{".py", ".pyw", ".pyi"}, Imports: Imports{Gated: true}},
	{ID: "java", Kind: KindSource, Exts: []string{".java"}, Imports: Imports{Implicit: []string{"java.lang"}}},
	{ID: "go", Kind: KindSource, Exts: []string{".go"}, Imports: Imports{MajorSuffix: true, Gated: true}},
	{ID: "c", Kind: KindSource, Exts: []string{".c", ".h"}},
	{ID: "cpp", Kind: KindSource, Exts: []string{".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".ipp", ".inl"}},
	{ID: "javascript", Kind: KindSource, Exts: []string{".js", ".mjs", ".cjs", ".jsx"}, Imports: Imports{ModulePrefix: "node:"}},
	{ID: "typescript", Kind: KindSource, Exts: []string{".ts", ".mts", ".cts", ".tsx"}, Imports: Imports{ModulePrefix: "node:"}},
	{
		ID:       "component",
		Kind:     KindSource,
		Exts:     []string{".svelte", ".vue", ".ftl", ".hbs", ".handlebars", ".ejs", ".erb", ".twig", ".liquid", ".njk", ".mustache"},
		ObsLang:  "typescript",
		Coverage: "embedded-script-only",
	},
	{ID: "rust", Kind: KindSource, Exts: []string{".rs"}, Imports: Imports{DeclValue: "mod"}},
	{ID: "csharp", Kind: KindSource, Exts: []string{".cs"}, Imports: Imports{UsingOpensNamespace: true}},
	{ID: "fsharp", Kind: KindSource, Exts: []string{".fs"}},
	{ID: "vb", Kind: KindSource, Exts: []string{".vb"}},
	{ID: "kotlin", Kind: KindSource, Exts: []string{".kt", ".kts"}, ObsLang: "java", Coverage: "token-reader"},
	{ID: "scala", Kind: KindSource, Exts: []string{".scala"}, ObsLang: "java", Coverage: "token-reader"},
	{ID: "swift", Kind: KindSource, Exts: []string{".swift"}},
	{ID: "groovy", Kind: KindSource, Exts: []string{".groovy", ".gradle"}, ObsLang: "java", Coverage: "token-reader"},
	{ID: "ruby", Kind: KindSource, Exts: []string{".rb"}, Coverage: "token-reader"},
	{ID: "php", Kind: KindSource, Exts: []string{".php"}},
	{ID: "perl", Kind: KindSource, Exts: []string{".pl", ".pm"}},
	{ID: "lua", Kind: KindSource, Exts: []string{".lua"}},
	{ID: "dart", Kind: KindSource, Exts: []string{".dart"}},
	{ID: "elixir", Kind: KindSource, Exts: []string{".ex", ".exs"}},
	{ID: "erlang", Kind: KindSource, Exts: []string{".erl"}},
	{ID: "haskell", Kind: KindSource, Exts: []string{".hs"}},
	{ID: "clojure", Kind: KindSource, Exts: []string{".clj"}},
	{ID: "shell", Kind: KindSource, Exts: []string{".sh", ".bash", ".zsh"}},
	{ID: "powershell", Kind: KindSource, Exts: []string{".ps1", ".psm1"}},
	{ID: "batch", Kind: KindSource, Exts: []string{".bat", ".cmd"}},
	{ID: "sql", Kind: KindSource, Exts: []string{".sql"}},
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
	{ID: "dockerfile", Kind: KindConfig},

	// Documents
	{ID: "markdown", Kind: KindDoc, Exts: []string{".md", ".markdown"}},
	{ID: "rst", Kind: KindDoc, Exts: []string{".rst"}},
	{ID: "asciidoc", Kind: KindDoc, Exts: []string{".adoc"}},
	{ID: "text", Kind: KindDoc, Exts: []string{".txt"}},

	// Keys, certificates, keystores
	{ID: "pem", Kind: KindKey, Exts: []string{".pem", ".crt", ".cer", ".key", ".csr", ".p8"}},
	{ID: "der", Kind: KindKey, Exts: []string{".der"}},
	{ID: "pkcs12", Kind: KindKey, Exts: []string{".p12", ".pfx"}},
	{ID: "jks", Kind: KindKey, Exts: []string{".jks", ".keystore", ".truststore"}},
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
