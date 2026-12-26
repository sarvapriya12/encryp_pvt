package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
)

func TestCrossFileExtraCases(t *testing.T) {
	t.Parallel()
	md5 := func(f finding.Finding) bool { return strings.Contains(f.Algorithm, "MD5") }
	bits1024 := func(f finding.Finding) bool { return f.KeyBits == 1024 }

	t.Run("js/aliased_import", func(t *testing.T) {
		t.Parallel()
		fs := batch2Scan(t, map[string]string{
			"consts.js": "export const ALG = \"md5\";\n",
			"a.js":      "const crypto = require(\"crypto\");\nimport { ALG as A } from \"./consts\";\ncrypto.createHash(A);\n",
		})
		if !mxHas(fs, md5) {
			t.Errorf("aliased JS import was not followed: %s", mxBrief(fs))
		}
	})

	t.Run("ts/namespace_import", func(t *testing.T) {
		t.Parallel()
		fs := batch2Scan(t, map[string]string{
			"sub/consts.ts": "export const ALG = \"md5\";\n",
			"a.ts":          "import * as crypto from \"crypto\";\nimport * as C from \"./sub/consts\";\ncrypto.createHash(C.ALG);\n",
		})
		if !mxHas(fs, md5) {
			t.Errorf("namespace TS import was not followed: %s", mxBrief(fs))
		}
	})

	t.Run("kotlin/companion_object", func(t *testing.T) {
		t.Parallel()
		fs := batch2Scan(t, map[string]string{
			"C.kt": "class C { companion object { const val ALG = \"MD5\" } }\n",
			"A.kt": "import java.security.MessageDigest\nfun f() { MessageDigest.getInstance(C.ALG) }\n",
		})
		if !mxHas(fs, md5) {
			t.Errorf("Kotlin companion object constant was not followed: %s", mxBrief(fs))
		}
	})

	t.Run("php/require_once_parens", func(t *testing.T) {
		t.Parallel()
		fs := batch2Scan(t, map[string]string{
			"consts.php": "<?php\nconst ALG = \"md5\";\n",
			"a.php":      "<?php\nrequire_once(\"consts.php\");\nhash(ALG, $x);\n",
		})
		if !mxHas(fs, md5) {
			t.Errorf("PHP require_once(...) was not followed: %s", mxBrief(fs))
		}
	})

	t.Run("rust/aliased_and_qualified", func(t *testing.T) {
		t.Parallel()
		fs := batch2Scan(t, map[string]string{
			"consts.rs": "pub const BITS: usize = 1024;\n",
			"main.rs":   "mod consts;\nuse consts::BITS as B;\nuse rsa::RsaPrivateKey;\nfn f() { RsaPrivateKey::new(&mut rng, B); }\n",
		})
		if !mxHas(fs, bits1024) {
			t.Errorf("Rust aliased use was not followed: %s", mxBrief(fs))
		}

		fsQual := batch2Scan(t, map[string]string{
			"consts.rs": "pub const BITS: usize = 1024;\n",
			"main.rs":   "mod consts;\nuse rsa::RsaPrivateKey;\nfn f() { RsaPrivateKey::new(&mut rng, consts::BITS); }\n",
		})
		if !mxHas(fsQual, bits1024) {
			t.Errorf("Rust mod + qualified path was not followed: %s", mxBrief(fsQual))
		}
	})

	t.Run("shadowed_by_local_or_param", func(t *testing.T) {
		t.Parallel()
		fsLocal := batch2Scan(t, map[string]string{
			"consts.js": "export const ALG = \"md5\";\n",
			"a.js":      "const crypto = require(\"crypto\");\nimport { ALG } from \"./consts\";\nfunction f() { let ALG = unknown(); crypto.createHash(ALG); }\n",
		})
		if mxHas(fsLocal, md5) {
			t.Errorf("local variable did not shadow imported constant: %s", mxBrief(fsLocal))
		}

		fsParam := batch2Scan(t, map[string]string{
			"consts.h": "#define ALG \"md5\"\n",
			"a.c":      "#include <openssl/evp.h>\n#include \"consts.h\"\nvoid f(const char *ALG) { EVP_get_digestbyname(ALG); }\n",
		})
		if mxHas(fsParam, md5) {
			t.Errorf("parameter did not shadow included constant: %s", mxBrief(fsParam))
		}
	})

	t.Run("disagreeing_candidates_not_guessed", func(t *testing.T) {
		t.Parallel()
		fs := batch2Scan(t, map[string]string{
			"a/C.cs": "static class C { public const string Alg = \"MD5\"; }\n",
			"b/C.cs": "static class C { public const string Alg = \"SHA256\"; }\n",
			"App.cs": "using System.Security.Cryptography;\nclass App { void F() { HashAlgorithm.Create(C.Alg); } }\n",
		})
		if mxHas(fs, md5) {
			t.Errorf("disagreeing constants picked one value: %s", mxBrief(fs))
		}
	})

	t.Run("outside_repo_path_not_followed", func(t *testing.T) {
		t.Parallel()
		fs := batch2Scan(t, map[string]string{
			"consts.h": "#define ALG \"md5\"\n",
			"a.c":      "#include <openssl/evp.h>\n#include \"../../consts.h\"\nvoid f(void) { EVP_get_digestbyname(ALG); }\n",
		})
		if mxHas(fs, md5) {
			t.Errorf("escaping relative include was followed: %s", mxBrief(fs))
		}
	})
}
