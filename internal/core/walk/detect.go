package walk

import (
	"bytes"
	"path"
	"strings"
	"unicode"

	"encrypinv/internal/core/lang"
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

// SourceLanguages returns the classified source languages in stable order.
// Readers use this list to keep syntax fallback coverage aligned with detection.
func SourceLanguages() []string { return lang.SourceLanguages() }

// manifestByExt maps extensions of project files that are manifests.
var manifestByExt = map[string]string{
	".csproj": "xml", ".fsproj": "xml", ".vbproj": "xml", ".nuspec": "xml", ".gemspec": "ruby",
}

// configByName lists well-known configuration files without a telling extension.
var configByName = map[string]string{
	"sshd_config": "ssh-config", "ssh_config": "ssh-config",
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
			id := langOfExt(path.Ext(inner))
			return kindOf(id, KindOther) == KindSource && id != ""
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
func Classify(rel string, head []byte) (id, kind, context string) {
	id, kind = detect(rel, head)
	return id, kind, ContextOf(rel)
}

func detect(rel string, head []byte) (id, kind string) {
	base := rel
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		base = rel[i+1:]
	}
	lower := strings.ToLower(base)
	ext := path.Ext(lower)
	head = bytes.TrimPrefix(head, []byte("\xef\xbb\xbf"))

	if l, ok := lang.ManifestKind(lower); ok {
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
	if l, ok := lang.ByFileName(lower); ok {
		return l, kindOf(l, KindOther)
	}
	if TemplateSource(rel) {
		inner := lower[:strings.LastIndexByte(lower, '.')]
		l := langOfExt(path.Ext(inner))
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
	if l, ok := lang.ByExt(ext); ok {
		if l == "c" && ext == ".h" && looksCpp(head) {
			l = "cpp"
		}
		return l, kindOf(l, KindOther)
	}
	// A picture or font stays an asset even when it embeds a script (graphviz SVG).
	if assetExt[ext] {
		return LangUnknown, KindAsset
	}
	// An unknown filename can still contain executable browser code. Require
	// markup at the start so a prose document quoting a script is not promoted.
	trimmed := bytes.TrimSpace(head)
	if (bytes.HasPrefix(trimmed, []byte("<")) || bytes.HasPrefix(trimmed, []byte("{{"))) &&
		bytes.Contains(bytes.ToLower(head), []byte("<script")) {
		return "component", KindSource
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

func kindOf(id, def string) string {
	if k := lang.Kind(id); k != "" {
		return k
	}
	return def
}

// langOfExt is the language id of a lower-case extension, or "".
func langOfExt(ext string) string {
	id, _ := lang.ByExt(ext)
	return id
}

// sniffKey recognises key material by its first bytes: a PEM armour line, an
// OpenSSH public key, or binary keystore headers (JKS, JCEKS, PKCS#12 PFX).
func sniffKey(head []byte) string {
	if len(head) >= 4 {
		switch {
		case head[0] == 0xfe && head[1] == 0xed && head[2] == 0xfe && head[3] == 0xed:
			return "jks"
		case head[0] == 0xce && head[1] == 0xce && head[2] == 0xce && head[3] == 0xce:
			return "jceks"
		}
	}
	if sniffPKCS12Prefix(head) {
		return "pkcs12"
	}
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

// derSeqContent returns the slice inside a DER SEQUENCE header (tag 0x30) when
// head starts with one, or nil otherwise.
func derSeqContent(b []byte) []byte {
	if len(b) < 2 || b[0] != 0x30 {
		return nil
	}
	l := b[1]
	if l&0x80 == 0 {
		return b[2:]
	}
	n := int(l & 0x7f)
	if n == 0 || n > 4 || len(b) < 2+n {
		return nil
	}
	return b[2+n:]
}

// sniffPKCS12Prefix reports whether head begins with a DER PKCS#12 PFX
// structure: SEQUENCE { version INTEGER 3, authSafe ContentInfo (pkcs7-data or
// pkcs7-signedData) }.
func sniffPKCS12Prefix(head []byte) bool {
	body := derSeqContent(head)
	if len(body) < 3 || body[0] != 0x02 || body[1] != 0x01 || body[2] != 0x03 {
		return false
	}
	authSafe := derSeqContent(body[3:])
	pkcs7Prefix := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07}
	if len(authSafe) < 11 || !bytes.HasPrefix(authSafe, pkcs7Prefix) {
		return false
	}
	return authSafe[10] == 0x01 || authSafe[10] == 0x02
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
