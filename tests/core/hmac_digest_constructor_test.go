package core_test

import (
	"testing"

	"encrypinv/internal/core/scan"
)

func TestHMACDigestConstructorRequiresAHashlibImport(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"direct.py": "import hmac\nimport hashlib\nhmac.new(key, message, hashlib.sha256)\n",
		"alias.py":  "import hmac\nfrom hashlib import sha256 as digest\nhmac.new(key, message, digest)\n",
		"other.py":  "import hmac\nimport other\nhmac.new(key, message, other.sha256)\n",
	})
	res := resolveScan(t, dir, scan.Options{})
	for file, want := range map[string]string{"direct.py": "SHA-256", "alias.py": "SHA-256", "other.py": ""} {
		f := resolveOne(t, res, file, 3)
		if f.Rule != "python-hmac-new" || f.Hash != want {
			t.Errorf("%s: rule=%q hash=%q, want HMAC hash %q", file, f.Rule, f.Hash, want)
		}
	}
}
