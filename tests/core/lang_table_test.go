package core_test

import (
	"reflect"
	"testing"

	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestLangTable(t *testing.T) {
	t.Parallel()

	// Verbatim copies of walk/detect.go maps.
	langByExt := map[string]string{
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
		".jceks": "jceks", ".bks": "bks",
		".asc": "pgp", ".gpg": "pgp",
	}

	kindByLang := map[string]string{
		"python": walk.KindSource, "java": walk.KindSource, "go": walk.KindSource, "c": walk.KindSource, "cpp": walk.KindSource,
		"javascript": walk.KindSource, "typescript": walk.KindSource, "component": walk.KindSource, "rust": walk.KindSource, "csharp": walk.KindSource,
		"fsharp": walk.KindSource, "vb": walk.KindSource, "kotlin": walk.KindSource, "scala": walk.KindSource, "swift": walk.KindSource,
		"groovy": walk.KindSource, "ruby": walk.KindSource, "php": walk.KindSource, "perl": walk.KindSource, "lua": walk.KindSource,
		"dart": walk.KindSource, "elixir": walk.KindSource, "erlang": walk.KindSource, "haskell": walk.KindSource, "clojure": walk.KindSource,
		"shell": walk.KindSource, "powershell": walk.KindSource, "batch": walk.KindSource, "sql": walk.KindSource, "html": walk.KindSource,
		"json": walk.KindConfig, "yaml": walk.KindConfig, "toml": walk.KindConfig, "ini": walk.KindConfig, "conf": walk.KindConfig,
		"properties": walk.KindConfig, "xml": walk.KindConfig, "env": walk.KindConfig, "hcl": walk.KindConfig,
		"nginx": walk.KindConfig, "apache": walk.KindConfig, "ssh-config": walk.KindConfig, "dockerfile": walk.KindConfig,
		"markdown": walk.KindDoc, "rst": walk.KindDoc, "asciidoc": walk.KindDoc, "text": walk.KindDoc,
		"pem": walk.KindKey, "der": walk.KindKey, "pkcs12": walk.KindKey, "jks": walk.KindKey, "jceks": walk.KindKey, "bks": walk.KindKey, "pgp": walk.KindKey, "ssh-key": walk.KindKey,
	}

	manifestByName := map[string]string{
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

	// Kind constants must equal walk's.
	kindPairs := [][2]string{
		{lang.KindSource, walk.KindSource},
		{lang.KindManifest, walk.KindManifest},
		{lang.KindConfig, walk.KindConfig},
		{lang.KindKey, walk.KindKey},
		{lang.KindDoc, walk.KindDoc},
		{lang.KindOther, walk.KindOther},
		{lang.KindAsset, walk.KindAsset},
	}
	for _, p := range kindPairs {
		if p[0] != p[1] {
			t.Errorf("kind constant mismatch: lang=%q walk=%q", p[0], p[1])
		}
	}

	// ByExt matches langByExt.
	for ext, want := range langByExt {
		got, ok := lang.ByExt(ext)
		if !ok || got != want {
			t.Errorf("ByExt(%q) = (%q, %v), want (%q, true)", ext, got, ok, want)
		}
	}
	if got, ok := lang.ByExt(".definitely-unknown-ext"); ok || got != "" {
		t.Errorf("ByExt(unknown) = (%q, %v), want (\"\", false)", got, ok)
	}

	// Kind matches kindByLang.
	for id, want := range kindByLang {
		if got := lang.Kind(id); got != want {
			t.Errorf("Kind(%q) = %q, want %q", id, got, want)
		}
	}
	if got := lang.Kind("definitely-unknown-id"); got != "" {
		t.Errorf("Kind(unknown) = %q, want \"\"", got)
	}

	// ManifestKind matches manifestByName.
	for name, want := range manifestByName {
		got, ok := lang.ManifestKind(name)
		if !ok || got != want {
			t.Errorf("ManifestKind(%q) = (%q, %v), want (%q, true)", name, got, ok, want)
		}
	}
	if got, ok := lang.ManifestKind("definitely-unknown-manifest"); ok || got != "" {
		t.Errorf("ManifestKind(unknown) = (%q, %v), want (\"\", false)", got, ok)
	}

	// SourceLanguages equals walk.SourceLanguages() (same elements, same order).
	if got, want := lang.SourceLanguages(), walk.SourceLanguages(); !reflect.DeepEqual(got, want) {
		t.Errorf("SourceLanguages() = %v, want %v", got, want)
	}

	// Get for unknown id returns Lang with only ID set.
	unk := lang.Get("definitely-unknown-id")
	if unk.ID != "definitely-unknown-id" || unk.Kind != "" || len(unk.Exts) != 0 || unk.ObsLang != "" || unk.Coverage != "" {
		t.Errorf("Get(unknown) = %+v, want only ID set", unk)
	}

	// ObsLang and Coverage checks across all IDs.
	wantObsLang := map[string]string{
		"kotlin":    "java",
		"scala":     "java",
		"groovy":    "java",
		"component": "typescript",
		"html":      "typescript",
	}
	// Coverage reasons from scan/run.go 468-479:
	//   "component", "html" -> "embedded-script-only" (scan.SkipEmbeddedOnly)
	//   "hcl"               -> "hcl-structure-limited" (scan.SkipHCLLimited)
	//   "kotlin", "scala", "groovy", "ruby" -> "token-reader" (scan.SkipTokenReader)
	wantCoverage := map[string]string{
		"component": "embedded-script-only",
		"html":      "embedded-script-only",
		"hcl":       "hcl-structure-limited",
		"kotlin":    "token-reader",
		"scala":     "token-reader",
		"groovy":    "token-reader",
		"ruby":      "token-reader",
	}
	if wantCoverage["component"] != scan.SkipEmbeddedOnly ||
		wantCoverage["hcl"] != scan.SkipHCLLimited ||
		wantCoverage["ruby"] != scan.SkipTokenReader {
		t.Fatalf("coverage constants drifted from scan")
	}

	ids := lang.IDs()
	if len(ids) == 0 {
		t.Fatal("IDs() is empty")
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			t.Errorf("IDs() not strictly sorted at %d: %q >= %q", i, ids[i-1], ids[i])
		}
	}
	for _, id := range ids {
		rec := lang.Get(id)
		if rec.ID != id {
			t.Errorf("Get(%q).ID = %q", id, rec.ID)
		}
		if got, want := rec.ObsLang, wantObsLang[id]; got != want {
			t.Errorf("Get(%q).ObsLang = %q, want %q", id, got, want)
		}
		if got, want := rec.Coverage, wantCoverage[id]; got != want {
			t.Errorf("Get(%q).Coverage = %q, want %q", id, got, want)
		}
		for _, ext := range rec.Exts {
			if gotID, ok := lang.ByExt(ext); !ok || gotID != id {
				t.Errorf("ByExt(%q) = (%q, %v), want (%q, true)", ext, gotID, ok, id)
			}
		}
	}
}
