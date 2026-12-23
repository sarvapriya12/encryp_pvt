package core_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/core/finding"
)

// A constant declared inside a function is not visible to another file.
func TestCrossFileLocalConstantIsNotExported(t *testing.T) {
	t.Parallel()
	for name, files := range map[string]map[string]string{
		"javascript": {
			"consts.js": "export const ALG = process.env.ALG || pick();\nfunction legacy() { const ALG = \"md5\"; return ALG; }\n",
			"a.js":      "const crypto = require(\"crypto\");\nimport { ALG } from \"./consts\";\ncrypto.createHash(ALG);\n",
		},
		"kotlin": {
			"C.kt": "object C {\n    fun legacy(): String {\n        val ALG = \"MD5\"\n        return ALG\n    }\n}\n",
			"A.kt": "import java.security.MessageDigest\nfun f() { MessageDigest.getInstance(C.ALG) }\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs := batch2Scan(t, files)
			if mxHas(fs, func(f finding.Finding) bool { return strings.Contains(f.Algorithm, "MD5") }) {
				t.Errorf("a local variable was followed from another file: %s", mxBrief(fs))
			}
		})
	}
}

func TestCrossFilePHPDirConstant(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"plain":         "require_once __DIR__ . \"/consts.php\";\n",
		"parenthesised": "require_once(__DIR__ . '/consts.php');\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs := batch2Scan(t, map[string]string{"consts.php": "<?php\nconst ALG = \"md5\";\n", "a.php": "<?php\n" + line + "hash(ALG, $x);\n"})
			if !mxHas(fs, func(f finding.Finding) bool { return strings.Contains(f.Algorithm, "MD5") }) {
				t.Errorf("__DIR__ include was not followed: %s", mxBrief(fs))
			}
		})
	}
}

// Many imports and many uses in one file must not cost their product.
func TestManyImportsFinishQuickly(t *testing.T) {
	if testing.Short() {
		t.Skip("large input")
	}
	var js, c strings.Builder
	js.WriteString("const crypto = require(\"crypto\");\n")
	c.WriteString("#include <openssl/evp.h>\n")
	for i := range 8000 {
		fmt.Fprintf(&js, "import { A%d } from \"./m%d\";\n", i, i)
		fmt.Fprintf(&c, "#include \"h%d.h\"\n", i)
	}
	for i := range 8000 {
		fmt.Fprintf(&js, "crypto.createHash(A%d);\n", i)
		fmt.Fprintf(&c, "void f%d(void){EVP_get_digestbyname(N%d);}\n", i, i)
	}
	for name, src := range map[string]string{"a.js": js.String(), "a.c": c.String()} {
		start := time.Now()
		batch2Scan(t, map[string]string{name: src})
		if d := time.Since(start); d > perfLimit(20*time.Second) {
			t.Errorf("%s took %s", name, d)
		}
	}
}
