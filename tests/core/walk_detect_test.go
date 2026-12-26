package core_test

import (
	"testing"

	"encrypinv/internal/core/walk"
)

func TestWalkClassifyTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		rel, head           string
		lang, kind, wantCtx string
	}{
		// languages by extension
		{rel: "a/b.py", lang: "python", kind: "source", wantCtx: "normal"},
		{rel: "Main.java", lang: "java", kind: "source", wantCtx: "normal"},
		{rel: "x.go", lang: "go", kind: "source", wantCtx: "normal"},
		{rel: "x.c", lang: "c", kind: "source", wantCtx: "normal"},
		{rel: "x.cpp", lang: "cpp", kind: "source", wantCtx: "normal"},
		{rel: "x.HPP", lang: "cpp", kind: "source", wantCtx: "normal"},
		{rel: "x.js", lang: "javascript", kind: "source", wantCtx: "normal"},
		{rel: "x.mjs", lang: "javascript", kind: "source", wantCtx: "normal"},
		{rel: "x.ts", lang: "typescript", kind: "source", wantCtx: "normal"},
		{rel: "x.tsx", lang: "typescript", kind: "source", wantCtx: "normal"},
		{rel: "x.rs", lang: "rust", kind: "source", wantCtx: "normal"},
		{rel: "x.cs", lang: "csharp", kind: "source", wantCtx: "normal"},
		{rel: "x.sh", lang: "shell", kind: "source", wantCtx: "normal"},
		// .h is C unless it uses C++ constructs
		{rel: "x.h", head: "#include <stdio.h>\nint f(void);", lang: "c", kind: "source", wantCtx: "normal"},
		{rel: "x.h", head: "#include <vector>\nstd::vector<int> v;", lang: "cpp", kind: "source", wantCtx: "normal"},
		{rel: "x.h", head: "namespace a { }", lang: "cpp", kind: "source", wantCtx: "normal"},
		// config formats
		{rel: "c.json", lang: "json", kind: "config", wantCtx: "normal"},
		{rel: "c.yaml", lang: "yaml", kind: "config", wantCtx: "normal"},
		{rel: "c.YML", lang: "yaml", kind: "config", wantCtx: "normal"},
		{rel: "c.toml", lang: "toml", kind: "config", wantCtx: "normal"},
		{rel: "site.conf", lang: "conf", kind: "config", wantCtx: "normal"},
		{rel: "nginx/nginx.conf", lang: "nginx", kind: "config", wantCtx: "normal"},
		{rel: "app.properties", lang: "properties", kind: "config", wantCtx: "normal"},
		{rel: "ssh/sshd_config", lang: "ssh-config", kind: "config", wantCtx: "normal"},
		{rel: "Dockerfile", lang: "dockerfile", kind: "config", wantCtx: "normal"},
		{rel: ".env", lang: "env", kind: "config", wantCtx: "normal"},
		{rel: ".env.production", lang: "env", kind: "config", wantCtx: "normal"},
		// manifests
		{rel: "pom.xml", lang: "xml", kind: "manifest", wantCtx: "normal"},
		{rel: "App.csproj", lang: "xml", kind: "manifest", wantCtx: "normal"},
		{rel: "go.mod", lang: "gomod", kind: "manifest", wantCtx: "normal"},
		{rel: "go.sum", lang: "gosum", kind: "manifest", wantCtx: "normal"},
		{rel: "Cargo.toml", lang: "toml", kind: "manifest", wantCtx: "normal"},
		{rel: "package.json", lang: "json", kind: "manifest", wantCtx: "normal"},
		{rel: "sub/package-lock.json", lang: "json", kind: "manifest", wantCtx: "normal"},
		{rel: "requirements.txt", lang: "requirements", kind: "manifest", wantCtx: "normal"},
		{rel: "requirements-dev.txt", lang: "requirements", kind: "manifest", wantCtx: "normal"},
		{rel: "build.gradle", lang: "groovy", kind: "manifest", wantCtx: "normal"},
		{rel: "build.gradle.kts", lang: "kotlin", kind: "manifest", wantCtx: "normal"},
		{rel: "pyproject.toml", lang: "toml", kind: "manifest", wantCtx: "normal"},
		{rel: "notes.txt", lang: "text", kind: "doc", wantCtx: "normal"},
		// keys and certificates
		{rel: "k.pem", lang: "pem", kind: "key", wantCtx: "normal"},
		{rel: "c.crt", lang: "pem", kind: "key", wantCtx: "normal"},
		{rel: "store.p12", lang: "pkcs12", kind: "key", wantCtx: "normal"},
		{rel: "store.jks", lang: "jks", kind: "key", wantCtx: "normal"},
		{rel: "store.jceks", lang: "jceks", kind: "key", wantCtx: "normal"},
		{rel: "store.bks", lang: "bks", kind: "key", wantCtx: "normal"},
		{rel: "store.bin", head: "\xfe\xed\xfe\xed\x00\x00\x00\x02", lang: "jks", kind: "key", wantCtx: "normal"},
		{rel: "store.bin", head: "\xce\xce\xce\xce\x00\x00\x00\x02", lang: "jceks", kind: "key", wantCtx: "normal"},
		{rel: "store.bin", head: "\x30\x20\x02\x01\x03\x30\x10\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01", lang: "pkcs12", kind: "key", wantCtx: "normal"},
		{rel: "id_rsa", head: "-----BEGIN OPENSSH PRIVATE KEY-----\n", lang: "pem", kind: "key", wantCtx: "normal"},
		{rel: "secret", head: "-----BEGIN PRIVATE KEY-----\nAAAA", lang: "pem", kind: "key", wantCtx: "normal"},
		{rel: "authorized", head: "ssh-ed25519 AAAAC3 me@host", lang: "ssh-key", kind: "key", wantCtx: "normal"},
		// a PEM block inside a source file does not make it a key
		{rel: "embed.py", head: "-----BEGIN PRIVATE KEY-----", lang: "python", kind: "source", wantCtx: "normal"},
		// shebang and sniff for files without a telling name
		{rel: "bin/tool", head: "#!/usr/bin/env python3\nprint(1)", lang: "python", kind: "source", wantCtx: "normal"},
		{rel: "bin/tool", head: "#!/usr/bin/python3.11\n", lang: "python", kind: "source", wantCtx: "normal"},
		{rel: "bin/tool", head: "#!/usr/bin/env -S node --flag\n", lang: "javascript", kind: "source", wantCtx: "normal"},
		{rel: "bin/run", head: "#!/bin/bash\n", lang: "shell", kind: "source", wantCtx: "normal"},
		{rel: "bin/run", head: "#!/usr/bin/env FOO=1 ruby\n", lang: "ruby", kind: "source", wantCtx: "normal"},
		{rel: "page", head: "<?php echo 1;", lang: "php", kind: "source", wantCtx: "normal"},
		{rel: "data", head: "<?xml version=\"1.0\"?>", lang: "xml", kind: "config", wantCtx: "normal"},
		{rel: "bin/x", head: "#!/opt/weird/interp\n", lang: "unknown", kind: "other", wantCtx: "normal"},
		{rel: "LICENSE", head: "MIT License", lang: "unknown", kind: "other", wantCtx: "normal"},
		{rel: "bom.py", head: "\xef\xbb\xbfprint(1)", lang: "python", kind: "source", wantCtx: "normal"},
		{rel: "bom", head: "\xef\xbb\xbf#!/usr/bin/env python\n", lang: "python", kind: "source", wantCtx: "normal"},
		// context tags
		{rel: "vendor/x.go", lang: "go", kind: "source", wantCtx: "vendored"},
		{rel: "a/node_modules/b/index.js", lang: "javascript", kind: "source", wantCtx: "vendored"},
		{rel: "third_party/lib.c", lang: "c", kind: "source", wantCtx: "vendored"},
		{rel: "Vendor/x.go", lang: "go", kind: "source", wantCtx: "vendored"},
		{rel: "vendor/tests/x_test.go", lang: "go", kind: "source", wantCtx: "vendored"},
		{rel: "tests/x.py", lang: "python", kind: "source", wantCtx: "test"},
		{rel: "src/test/java/FooTest.java", lang: "java", kind: "source", wantCtx: "test"},
		{rel: "src/test/java/Helper.java", lang: "java", kind: "source", wantCtx: "test"},
		{rel: "__tests__/a.js", lang: "javascript", kind: "source", wantCtx: "test"},
		{rel: "App.Tests/Case.cs", lang: "csharp", kind: "source", wantCtx: "test"},
		{rel: "pkg/foo_test.go", lang: "go", kind: "source", wantCtx: "test"},
		{rel: "pkg/test_foo.py", lang: "python", kind: "source", wantCtx: "test"},
		{rel: "pkg/conftest.py", lang: "python", kind: "source", wantCtx: "test"},
		{rel: "web/a.test.js", lang: "javascript", kind: "source", wantCtx: "test"},
		{rel: "web/a.spec.ts", lang: "typescript", kind: "source", wantCtx: "test"},
		{rel: "src/FooTests.cs", lang: "csharp", kind: "source", wantCtx: "test"},
		{rel: "src/TestFoo.java", lang: "java", kind: "source", wantCtx: "test"},
		// names that only look like tests
		{rel: "src/Latest.java", lang: "java", kind: "source", wantCtx: "normal"},
		{rel: "src/Contest.java", lang: "java", kind: "source", wantCtx: "normal"},
		{rel: "src/Testing.java", lang: "java", kind: "source", wantCtx: "normal"},
		{rel: "src/attestation.go", lang: "go", kind: "source", wantCtx: "normal"},
		{rel: "contests/a.py", lang: "python", kind: "source", wantCtx: "normal"},
		{rel: "testing/a.go", lang: "go", kind: "source", wantCtx: "normal"},
		// a picture stays an asset even when it embeds a script (graphviz SVG)
		{rel: "docs/prof.svg", head: "<svg><script>zoom()</script></svg>", lang: "unknown", kind: "asset", wantCtx: "normal"},
	}
	for _, c := range cases {
		name := c.rel
		if c.head != "" {
			name += " [" + c.head[:min(len(c.head), 12)] + "]"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lang, kind, ctx := walk.Classify(c.rel, []byte(c.head))
			if lang != c.lang || kind != c.kind || ctx != c.wantCtx {
				t.Fatalf("Classify(%q) = %s/%s/%s, want %s/%s/%s", c.rel, lang, kind, ctx, c.lang, c.kind, c.wantCtx)
			}
		})
	}
}

func TestWalkClassifyIsPure(t *testing.T) {
	t.Parallel()
	for i := 0; i < 3; i++ {
		a, b, c := walk.Classify("x/y/z.go", []byte("package x"))
		if a != "go" || b != "source" || c != "normal" {
			t.Fatal(a, b, c)
		}
	}
	// nil head is allowed (unreadable file)
	if l, k, _ := walk.Classify("x.py", nil); l != "python" || k != "source" {
		t.Fatal(l, k)
	}
}
