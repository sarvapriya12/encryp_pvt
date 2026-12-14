package walk

import (
	"bytes"
	"path"
	"sort"
	"strings"
	"unicode"
)

// Kinds of file.
const (
	KindSource   = "source"   // program source code
	KindManifest = "manifest" // dependency / build manifest or lock file
	KindConfig   = "config"   // configuration and structured data meant for tools
	KindKey      = "key"      // key, certificate or keystore
	KindDoc      = "doc"      // documentation and plain text
	KindOther    = "other"
	KindAsset    = "asset" // image, font or media file
)

// Context tags travel with findings; they never exclude a file.
const (
	ContextNormal   = "normal"
	ContextTest     = "test"
	ContextVendored = "vendored"
)

// LangUnknown is the language of a file nothing recognised.
const LangUnknown = "unknown"

// langByExt maps a lower-case extension (with the dot) to a language id.
var langByExt = map[string]string{
	".py": "python", ".pyw": "python", ".pyi": "python",
	".java": "java",
	".go":   "go",
	".c":    "c", ".h": "c",
	".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".c++": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".h++": "cpp", ".ipp": "cpp", ".inl": "cpp",
	".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
	".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescript",
	".svelte": "component", ".vue": "component",
	".ftl": "component", ".hbs": "component", ".handlebars": "component",
	".ejs": "component", ".erb": "component", ".twig": "component",
	".liquid": "component", ".njk": "component", ".mustache": "component",
	".rs": "rust",
	".cs": "csharp",
	".fs": "fsharp", ".vb": "vb",
	".kt": "kotlin", ".kts": "kotlin",
	".scala": "scala", ".swift": "swift", ".groovy": "groovy", ".gradle": "groovy",
	".rb": "ruby", ".php": "php", ".pl": "perl", ".pm": "perl", ".lua": "lua", ".dart": "dart",
	".ex": "elixir", ".exs": "elixir", ".erl": "erlang", ".hs": "haskell", ".clj": "clojure",
	".sh": "shell", ".bash": "shell", ".zsh": "shell",
	".ps1": "powershell", ".psm1": "powershell",
	".bat": "batch", ".cmd": "batch",
	".sql":  "sql",
	".html": "html", ".htm": "html",
	".css": "css",
	// configuration formats
	".json": "json", ".jsonc": "json", ".json5": "json",
	".yaml": "yaml", ".yml": "yaml",
	".toml": "toml",
	".ini":  "ini", ".cfg": "ini",
	".conf": "conf", ".cnf": "conf",
	".properties": "properties",
	".xml":        "xml", ".config": "xml",
	".env": "env",
	".tf":  "hcl", ".hcl": "hcl",
	// data and documents
	".jsonl": "jsonl", ".ndjson": "jsonl", ".csv": "csv",
	".md": "markdown", ".markdown": "markdown", ".rst": "rst", ".adoc": "asciidoc", ".txt": "text",
	// keys, certificates, keystores
	".pem": "pem", ".crt": "pem", ".cer": "pem", ".key": "pem", ".csr": "pem", ".p8": "pem",
	".der": "der", ".p12": "pkcs12", ".pfx": "pkcs12",
	".jks": "jks", ".keystore": "jks", ".truststore": "jks",
	".asc": "pgp", ".gpg": "pgp",
}

var kindByLang = map[string]string{
	"python": KindSource, "java": KindSource, "go": KindSource, "c": KindSource, "cpp": KindSource,
	"javascript": KindSource, "typescript": KindSource, "component": KindSource, "rust": KindSource, "csharp": KindSource,
	"fsharp": KindSource, "vb": KindSource, "kotlin": KindSource, "scala": KindSource, "swift": KindSource,
	"groovy": KindSource, "ruby": KindSource, "php": KindSource, "perl": KindSource, "lua": KindSource,
	"dart": KindSource, "elixir": KindSource, "erlang": KindSource, "haskell": KindSource, "clojure": KindSource,
	"shell": KindSource, "powershell": KindSource, "batch": KindSource, "sql": KindSource, "html": KindSource,
	"json": KindConfig, "yaml": KindConfig, "toml": KindConfig, "ini": KindConfig, "conf": KindConfig,
	"properties": KindConfig, "xml": KindConfig, "env": KindConfig, "hcl": KindConfig,
	"nginx": KindConfig, "apache": KindConfig, "ssh-config": KindConfig, "dockerfile": KindConfig,
	"markdown": KindDoc, "rst": KindDoc, "asciidoc": KindDoc, "text": KindDoc,
	"pem": KindKey, "der": KindKey, "pkcs12": KindKey, "jks": KindKey, "pgp": KindKey, "ssh-key": KindKey,
}

// SourceLanguages returns the classified source languages in stable order.
// Readers use this list to keep syntax fallback coverage aligned with detection.
func SourceLanguages() []string {
	var langs []string
	for lang, kind := range kindByLang {
		if kind == KindSource {
			langs = append(langs, lang)
		}
	}
	sort.Strings(langs)
	return langs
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

// manifestByExt maps extensions of project files that are manifests.
var manifestByExt = map[string]string{
	".csproj": "xml", ".fsproj": "xml", ".vbproj": "xml", ".nuspec": "xml", ".gemspec": "ruby",
}

// configByName lists well-known configuration files without a telling extension.
var configByName = map[string]string{
	"dockerfile": "dockerfile", "sshd_config": "ssh-config", "ssh_config": "ssh-config",
	"nginx.conf": "nginx", "httpd.conf": "apache", ".htaccess": "apache",
	".gitignore": "ignore", ".encrypinvignore": "ignore", ".dockerignore": "ignore",
}

// TemplateSource reports a source file whose last suffix is a template wrapper.
// The inner extension determines the syntax reader; template directives remain
// an explicit partial-coverage gap.
func TemplateSource(rel string) bool {
	lower := strings.ToLower(path.Base(rel))
	for _, suffix := range []string{".tpl", ".tmpl", ".j2", ".in"} {
		if strings.HasSuffix(lower, suffix) {
			inner := strings.TrimSuffix(lower, suffix)
			lang := langByExt[path.Ext(inner)]
			return kindOf(lang, KindOther) == KindSource && lang != ""
		}
	}
	return false
}

// keyByName lists well-known key file names (the content decides the format).
var keyByName = map[string]bool{
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
}

// Classify decides language, kind and context of a file from its repo-relative
// slash path and the first bytes of its content (nil when unreadable). It is
// pure: no I/O, same answer for the same input.
func Classify(rel string, head []byte) (lang, kind, context string) {
	lang, kind = detect(rel, head)
	return lang, kind, ContextOf(rel)
}

func detect(rel string, head []byte) (lang, kind string) {
	base := rel
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		base = rel[i+1:]
	}
	lower := strings.ToLower(base)
	ext := path.Ext(lower)
	head = bytes.TrimPrefix(head, []byte("\xef\xbb\xbf"))

	if l, ok := manifestByName[lower]; ok {
		return l, KindManifest
	}
	if strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt") ||
		strings.HasSuffix(lower, "-requirements.txt") {
		return "requirements", KindManifest
	}
	if l, ok := manifestByExt[ext]; ok {
		return l, KindManifest
	}
	if l, ok := configByName[lower]; ok {
		return l, kindOf(l, KindConfig)
	}
	if strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".dockerfile") {
		return "dockerfile", KindConfig
	}
	if TemplateSource(rel) {
		inner := lower[:strings.LastIndexByte(lower, '.')]
		l := langByExt[path.Ext(inner)]
		return l, KindSource
	}
	if lower == ".env" || strings.HasPrefix(lower, ".env.") {
		return "env", KindConfig
	}
	if lower == "makefile" || lower == "gnumakefile" {
		return "make", KindSource
	}
	if keyByName[lower] {
		if l := sniffKey(head); l != "" {
			return l, KindKey
		}
		return "pem", KindKey
	}
	if l, ok := langByExt[ext]; ok {
		if l == "c" && ext == ".h" && looksCpp(head) {
			l = "cpp"
		}
		return l, kindOf(l, KindOther)
	}
	// An unknown filename can still contain executable browser code. Require
	// markup at the start so a prose document quoting a script is not promoted.
	trimmed := bytes.TrimSpace(head)
	if (bytes.HasPrefix(trimmed, []byte("<")) || bytes.HasPrefix(trimmed, []byte("{{"))) &&
		bytes.Contains(bytes.ToLower(head), []byte("<script")) {
		return "component", KindSource
	}
	if assetExt[ext] {
		return LangUnknown, KindAsset
	}
	// No telling extension: shebang, then a small content sniff.
	if l := shebangLang(head); l != "" {
		return l, kindOf(l, KindSource)
	}
	if bytes.HasPrefix(head, []byte("<?php")) {
		return "php", KindSource
	}
	if l := sniffKey(head); l != "" {
		return l, KindKey
	}
	if bytes.HasPrefix(head, []byte("<?xml")) {
		return "xml", KindConfig
	}
	return LangUnknown, KindOther
}

var assetExt = map[string]bool{
	".svg": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".bmp": true, ".ico": true,
	".tif": true, ".tiff": true, ".avif": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp3": true, ".mp4": true, ".wav": true, ".ogg": true, ".webm": true,
}

func kindOf(lang, def string) string {
	if k, ok := kindByLang[lang]; ok {
		return k
	}
	return def
}

// sniffKey recognises key material by its first bytes: a PEM armour line or an
// OpenSSH public key.
func sniffKey(head []byte) string {
	h := bytes.TrimLeft(head, " \t\r\n")
	if bytes.HasPrefix(h, []byte("-----BEGIN ")) {
		return "pem"
	}
	for _, p := range []string{"ssh-rsa ", "ssh-ed25519 ", "ssh-dss ", "ecdsa-sha2-", "sk-ssh-ed25519@", "sk-ecdsa-sha2-"} {
		if bytes.HasPrefix(h, []byte(p)) {
			return "ssh-key"
		}
	}
	return ""
}

// looksCpp separates C++ headers from C headers using constructs C lacks.
func looksCpp(head []byte) bool {
	for _, s := range []string{"namespace ", "class ", "template<", "template <", "#include <iostream>", "#include <string>", "#include <vector>", "std::", "public:", "private:", "extern \"C++\""} {
		if bytes.Contains(head, []byte(s)) {
			return true
		}
	}
	return false
}

// shebangLang returns the language of an interpreter named on a "#!" line.
func shebangLang(head []byte) string {
	if !bytes.HasPrefix(head, []byte("#!")) {
		return ""
	}
	line := head[2:]
	if i := bytes.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return ""
	}
	interp := path.Base(strings.ReplaceAll(fields[0], "\\", "/"))
	if interp == "env" {
		interp = ""
		for _, f := range fields[1:] {
			if strings.HasPrefix(f, "-") || strings.Contains(f, "=") {
				continue
			}
			interp = path.Base(f)
			break
		}
	}
	interp = strings.ToLower(interp)
	switch {
	case strings.HasPrefix(interp, "python"):
		return "python"
	case interp == "node" || interp == "nodejs" || interp == "deno" || interp == "bun":
		return "javascript"
	case interp == "ts-node" || interp == "tsx":
		return "typescript"
	case strings.HasPrefix(interp, "ruby"):
		return "ruby"
	case strings.HasPrefix(interp, "perl"):
		return "perl"
	case strings.HasPrefix(interp, "php"):
		return "php"
	case strings.HasPrefix(interp, "lua"):
		return "lua"
	case interp == "pwsh" || interp == "powershell":
		return "powershell"
	case interp == "sh" || interp == "bash" || interp == "zsh" || interp == "dash" || interp == "ksh" || interp == "ash":
		return "shell"
	case interp == "groovy":
		return "groovy"
	}
	return ""
}

var vendoredDirs = map[string]bool{
	"vendor": true, "node_modules": true, "third_party": true, "third-party": true, "thirdparty": true,
	"bower_components": true, "site-packages": true, "dist-packages": true, "pods": true,
}

var testDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true, "testdata": true, "e2e": true,
	"test-framework": true, "test_framework": true,
}

// ContextOf tags a repo-relative slash path as vendored, test or normal.
// Vendored wins over test (a test inside vendor/ is still third-party code).
// Directory names are compared case-insensitively.
func ContextOf(rel string) string {
	parts := strings.Split(rel, "/")
	dirs := parts[:len(parts)-1]
	for _, d := range dirs {
		if vendoredDirs[strings.ToLower(d)] {
			return ContextVendored
		}
	}
	for _, d := range dirs {
		l := strings.ToLower(d)
		if testDirs[l] || strings.HasSuffix(l, ".tests") || strings.HasSuffix(l, ".test") ||
			strings.HasSuffix(l, "-tests") || strings.HasSuffix(l, "_tests") || strings.HasSuffix(l, ".unittests") {
			return ContextTest
		}
	}
	if isTestFileName(parts[len(parts)-1]) {
		return ContextTest
	}
	return ContextNormal
}

// isTestFileName applies the common naming conventions: foo_test.go,
// test_foo.py, conftest.py, foo.test.js, foo.spec.ts, FooTest.java,
// FooTests.cs, TestFoo.java.
func isTestFileName(name string) bool {
	lower := strings.ToLower(name)
	if lower == "conftest.py" || strings.Contains(lower, ".test.") || strings.Contains(lower, ".spec.") {
		return true
	}
	stem := name
	if i := strings.IndexByte(stem, '.'); i > 0 {
		stem = stem[:i]
	}
	ls := strings.ToLower(stem)
	if strings.HasSuffix(ls, "_test") || strings.HasSuffix(ls, "_tests") || strings.HasPrefix(ls, "test_") {
		return true
	}
	// CamelCase forms need the capital T so "Latest" and "Contest" do not count.
	if strings.HasSuffix(stem, "Test") || strings.HasSuffix(stem, "Tests") {
		return true
	}
	if strings.HasPrefix(stem, "Test") && len(stem) > 4 {
		r := []rune(stem[4:])
		if unicode.IsUpper(r[0]) || r[0] == '_' || unicode.IsDigit(r[0]) {
			return true
		}
	}
	return false
}
