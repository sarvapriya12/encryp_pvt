package core_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

// keystoreFindings scans one keystore file and returns the keystore findings.
func keystoreFindings(t *testing.T, name string, content []byte) []finding.Finding {
	t.Helper()
	res := resolveScan(t, resolveTree(t, map[string]string{name: string(content)}), scan.Options{NoSignals: true})
	var out []finding.Finding
	for _, f := range res.Document.Findings {
		if strings.HasPrefix(f.Rule, "keystore.") {
			out = append(out, f)
		}
	}
	return out
}

func readKeystoreFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "keystore", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hasKeystoreFinding(fs []finding.Finding, alg, mode, hash string) bool {
	for _, f := range fs {
		if f.Algorithm == alg && (mode == "" || f.Mode == mode) && (hash == "" || f.Hash == hash) && f.Status == "resolved" {
			return true
		}
	}
	return false
}

// A legacy PKCS #12 file states its key protection (3DES with SHA-1 in CBC
// mode) and its integrity digest (SHA-1) in the unencrypted outer structure.
func TestKeystorePKCS12Legacy(t *testing.T) {
	fs := keystoreFindings(t, "legacy.p12", readKeystoreFixture(t, "legacy.p12"))
	if !hasKeystoreFinding(fs, "3DES", "CBC", "SHA-1") {
		t.Errorf("legacy.p12: no 3DES/CBC/SHA-1 key-protection finding: %+v", fs)
	}
	if !hasKeystoreFinding(fs, "SHA-1", "", "") {
		t.Errorf("legacy.p12: no SHA-1 integrity finding: %+v", fs)
	}
	for _, f := range fs {
		if f.Rule != "keystore.pkcs12" {
			t.Errorf("unexpected rule %q", f.Rule)
		}
	}
}

// A modern PKCS #12 file uses PBES2: PBKDF2 with HMAC-SHA-256 and AES-256-CBC.
func TestKeystorePKCS12Modern(t *testing.T) {
	fs := keystoreFindings(t, "modern.p12", readKeystoreFixture(t, "modern.p12"))
	if !hasKeystoreFinding(fs, "AES", "CBC", "") {
		t.Errorf("modern.p12: no AES-CBC finding: %+v", fs)
	}
	if !hasKeystoreFinding(fs, "PBKDF2", "", "SHA-256") {
		t.Errorf("modern.p12: no PBKDF2/SHA-256 finding: %+v", fs)
	}
	if !hasKeystoreFinding(fs, "SHA-256", "", "") {
		t.Errorf("modern.p12: no SHA-256 integrity finding: %+v", fs)
	}
	if hasKeystoreFinding(fs, "3DES", "", "") {
		t.Errorf("modern.p12 must not report 3DES: %+v", fs)
	}
}

// A JKS file states no algorithm in its structure: it is reported once as
// unknown, with the format, and no algorithm is guessed.
func TestKeystoreJKSUnknown(t *testing.T) {
	fs := keystoreFindings(t, "test.jks", readKeystoreFixture(t, "test.jks"))
	if len(fs) != 1 {
		t.Fatalf("test.jks: want one finding, got %+v", fs)
	}
	if f := fs[0]; f.Rule != "keystore.jks" || f.Status != "unknown" || f.Algorithm != "" {
		t.Errorf("test.jks: got rule=%q status=%q algorithm=%q, want keystore.jks unknown with no algorithm", f.Rule, f.Status, f.Algorithm)
	}
}

// Damaged keystores never panic and are reported as unknown with a reason.
func TestKeystoreDamagedFiles(t *testing.T) {
	legacy := readKeystoreFixture(t, "legacy.p12")
	jks := readKeystoreFixture(t, "test.jks")
	cases := map[string][]byte{
		"truncated.p12": legacy[:60],
		"garbage.p12":   append([]byte{0x30, 0x03, 0x02, 0x01, 0x03}, make([]byte, 20)...),
		"truncated.jks": jks[:30],
		"badcount.jks":  append([]byte{0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2, 0xff, 0xff, 0xff, 0xff}, make([]byte, 40)...),
		"empty.p12":     {},
	}
	for name, content := range cases {
		fs := keystoreFindings(t, name, content)
		for _, f := range fs {
			if f.Status != "unknown" || f.Algorithm != "" {
				t.Errorf("%s: damaged keystore must be unknown with no algorithm, got %+v", name, f)
			}
			if strings.TrimSpace(f.Detail) == "" {
				t.Errorf("%s: unknown finding without a reason", name)
			}
		}
	}
}
