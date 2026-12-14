package core_test

import (
	"testing"

	"encrypinv/internal/core/finding"
)

func TestPythonReceiverTypesAndConflicts(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"a.py": `from cryptography.fernet import Fernet
import pyotp
import lookalike

def protect(key, data, secret, code):
    cipher = Fernet(key)
    cipher.encrypt(data)
    cipher.decrypt(data)
    totp = pyotp.TOTP(secret)
    totp.verify(code)
    other = lookalike.Fernet(key)
    other.encrypt(data)
    cipher = unknown
    cipher.encrypt(data)

class Vault:
    def __init__(self, key):
        self.cipher = Fernet(key)
    def open(self, data):
        return self.cipher.decrypt(data)
`})
	fs, _ := suppressFindings(t, dir, "--no-signals")
	byLine := map[int][]finding.Finding{}
	for _, f := range fs {
		byLine[f.Line] = append(byLine[f.Line], f)
	}
	for line, rule := range map[int]string{7: "python-fernet-encrypt-use", 8: "python-fernet-decrypt-use", 10: "python-pyotp-totp-verify"} {
		found := false
		for _, f := range byLine[line] {
			if f.Rule == rule {
				found = true
			}
		}
		if !found {
			t.Errorf("line %d missing %s: %+v", line, rule, byLine[line])
		}
	}
	if len(byLine[12]) != 0 {
		t.Errorf("lookalike receiver matched: %+v", byLine[12])
	}
	if len(byLine[14]) != 1 || byLine[14][0].Status != finding.StatusUnknown {
		t.Errorf("conflicting receiver was guessed: %+v", byLine[14])
	}
	if len(byLine[20]) != 1 || byLine[20][0].Rule != "python-fernet-decrypt-use" {
		t.Errorf("class field receiver missed: %+v", byLine[20])
	}
}

func TestAESGCMReceiverOperation(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"a.py": `from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def decrypt_license(key, nonce, ciphertext):
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)
`})
	fs, _ := suppressFindings(t, dir, "--no-signals")
	for _, f := range fs {
		if f.Line == 5 && f.Rule == "python-aesgcm-decrypt-use" && f.Role == "decrypt" && f.Triage == finding.TriageReview {
			return
		}
	}
	t.Errorf("AESGCM decrypt operation absent: %+v", fs)
}
