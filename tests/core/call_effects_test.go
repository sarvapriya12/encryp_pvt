package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

func TestCallEffectsDirectLibraryOperations(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"pgp/pgp.go": `package pgp
import "github.com/ProtonMail/go-crypto/openpgp"
func protect(out, recipients, in, keys any) {
    _, _ = openpgp.Encrypt(out, recipients, nil, nil, nil)
    _, _ = openpgp.ReadMessage(in, keys, nil, nil)
    lookalike.Encrypt(out, recipients)
}
`,
		"hash/Hash.java": `import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
class Hash {
    void encode(char[] password, byte[] output) {
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.generateBytes(password, output);
        lookalike.generateBytes(password, output);
    }
}
`,
	})
	res := resolveScan(t, dir, scan.Options{})
	for _, tc := range []struct {
		file                          string
		line                          int
		rule, status, algorithm, role string
	}{
		{"pgp/pgp.go", 4, "go-protonmail-openpgp-encrypt-effect", finding.StatusUnknown, "", "encrypt"},
		{"pgp/pgp.go", 5, "go-protonmail-openpgp-readmessage-effect", finding.StatusUnknown, "", "unknown"},
		{"hash/Hash.java", 5, "java-bouncycastle-argon2-generatebytes-effect", finding.StatusResolved, "Argon2", "kdf"},
	} {
		f := resolveOne(t, res, tc.file, tc.line)
		if f.Rule != tc.rule || f.Status != tc.status || f.Algorithm != tc.algorithm || f.Role != tc.role || f.Triage != finding.TriageReview {
			t.Errorf("%s:%d: got %+v", tc.file, tc.line, f)
		}
	}
	for _, tc := range []struct {
		file string
		line int
	}{{"pgp/pgp.go", 6}, {"hash/Hash.java", 6}} {
		if fs := resolveAt(res, tc.file, tc.line); len(fs) != 0 {
			t.Errorf("lookalike %s:%d matched: %+v", tc.file, tc.line, fs)
		}
	}
}

func TestCallNameEffectsAcrossLanguages(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"a.py":   "def f(interface, otp):\n    return interface.validate_otp(otp)\n\ndef g(interface, otp):\n    return interface.validate_otp_mode(otp)\n",
		"a.go":   "package a\nfunc f(auth Auth, code string) { auth.verify_otp(code) }\n",
		"A.java": "class A { boolean check(Auth auth, String code) { return auth.validate_otp(code); } }\n",
		"a.ts":   "export function check(auth: Auth, code: string) { return auth.verify_otp(code) }\n",
		"a.js":   "function check(auth, code) { return auth.validate_otp(code) }\n",
		"A.cs":   "class A { bool Check(Auth auth, string code) { return auth.verify_otp(code); } }\n",
		"a.rs":   "fn check(auth: &Auth, code: &str) { auth.validate_otp(code); }\n",
	})
	res := resolveScan(t, dir, scan.Options{})
	for _, tc := range []struct {
		file string
		line int
		rule string
	}{
		{"a.py", 2, "generic-validate-otp-call-effect"},
		{"a.go", 2, "generic-verify-otp-call-effect"},
		{"A.java", 1, "generic-validate-otp-call-effect"},
		{"a.ts", 1, "generic-verify-otp-call-effect"},
		{"a.js", 1, "generic-validate-otp-call-effect"},
		{"A.cs", 1, "generic-verify-otp-call-effect"},
		{"a.rs", 1, "generic-validate-otp-call-effect"},
	} {
		found := false
		for _, f := range resolveAt(res, tc.file, tc.line) {
			if f.Rule == tc.rule {
				found = true
				if f.Status != finding.StatusUnknown || f.Confidence != "low" || f.Triage != finding.TriageReview || !strings.Contains(f.Detail, "exact call name") {
					t.Errorf("%s:%d: incorrect uncertainty: %+v", tc.file, tc.line, f)
				}
			}
		}
		if !found {
			t.Errorf("%s:%d: missing %s; findings: %+v", tc.file, tc.line, tc.rule, resolveAt(res, tc.file, tc.line))
		}
	}
	if fs := resolveAt(res, "a.py", 5); len(fs) != 0 {
		t.Errorf("near-miss method matched: %+v", fs)
	}
}
