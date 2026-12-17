package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/scan"
)

// A traditional encrypted PEM block states its cipher in the DEK-Info header.
// The cipher is a fact (3DES in CBC mode); the key type is inside the
// encryption and the label is not proof of it, so none is reported.
func TestLegacyEncryptedPEMReportsHeaderCipher(t *testing.T) {
	pemText := "-----BEGIN RSA PRIVATE KEY-----\r\n" +
		"Proc-Type: 4,ENCRYPTED\r\n" +
		"DEK-Info: DES-EDE3-CBC,7487BB8910A3741B\r\n\r\n" +
		"iL7m48mbFSIy1Y5xbXWwPTR07ufx\r\n" +
		"-----END RSA PRIVATE KEY-----\r\n"
	res := resolveScan(t, resolveTree(t, map[string]string{"key.pem": pemText}), scan.Options{NoSignals: true})
	var found bool
	for _, f := range resolveAt(res, "key.pem", 1) {
		if f.Rule != "pem.legacy-encrypted" {
			continue
		}
		found = true
		if f.Algorithm != "3DES" || f.Mode != "CBC" || f.Role != "encrypt" {
			t.Errorf("got algorithm=%q mode=%q role=%q, want 3DES CBC encrypt", f.Algorithm, f.Mode, f.Role)
		}
		if !strings.Contains(f.Detail, "key type is inside the encryption") {
			t.Errorf("detail does not say the key type is hidden: %q", f.Detail)
		}
	}
	if !found {
		t.Fatalf("no pem.legacy-encrypted finding: %+v", resolveAt(res, "key.pem", 1))
	}
}

// An unknown cipher name stays unknown; nothing is guessed.
func TestLegacyEncryptedPEMUnknownCipher(t *testing.T) {
	pemText := "-----BEGIN RSA PRIVATE KEY-----\n" +
		"Proc-Type: 4,ENCRYPTED\n" +
		"DEK-Info: NOT-A-CIPHER-CBC,00112233\n\n" +
		"iL7m48mbFSIy1Y5xbXWwPTR07ufx\n" +
		"-----END RSA PRIVATE KEY-----\n"
	res := resolveScan(t, resolveTree(t, map[string]string{"key.pem": pemText}), scan.Options{NoSignals: true})
	for _, f := range resolveAt(res, "key.pem", 1) {
		if f.Rule == "pem.legacy-encrypted" {
			if f.Status != "unknown" || f.Algorithm != "" {
				t.Errorf("unknown cipher must stay unknown with no algorithm: status=%q algorithm=%q", f.Status, f.Algorithm)
			}
			return
		}
	}
	t.Fatal("no pem.legacy-encrypted finding for an unknown cipher")
}
