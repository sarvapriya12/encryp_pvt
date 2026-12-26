package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/datasync"
)

// signedFolder builds a plain folder of files with a checksum list and signs it
// the way the static kind does, with a throwaway key.
func signedFolder(t *testing.T) (dir string, pub ed25519.PublicKey, a *app) {
	t.Helper()
	pubKey, priv, err := datasync.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := datasync.MarshalPrivateKeyPEM(priv)
	keyFile := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(keyFile, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "doc.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a = &app{cfg: config{Key: keyFile, Keys: []ed25519.PublicKey{pubKey}}, log: &bytes.Buffer{}, ctx: context.Background()}
	if err := writeSums(dir); err != nil {
		t.Fatal(err)
	}
	if err := a.signStatic(dir); err != nil {
		t.Fatal(err)
	}
	return dir, pubKey, a
}

func TestSignedFolderVerifiesAndTamperingIsCaught(t *testing.T) {
	dir, _, a := signedFolder(t)
	if err := a.verifyStaticSigned(dir); err != nil {
		t.Fatalf("a freshly signed folder must verify: %v", err)
	}
	// Another file added together with a matching checksum list, but the old signature.
	if err := os.WriteFile(filepath.Join(dir, "evil.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeSums(dir); err != nil {
		t.Fatal(err)
	}
	err := a.verifyStaticSigned(dir)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("a changed checksum list with the old signature must be refused, got %v", err)
	}
}

func TestSignatureFromAnotherKeyIsRefused(t *testing.T) {
	dir, _, a := signedFolder(t)
	other, _, err := datasync.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.Keys = []ed25519.PublicKey{other}
	if err := a.verifyStaticSigned(dir); err == nil {
		t.Fatal("a signature by a key that is not trusted must be refused")
	}
}

func TestMissingSignatureIsAnErrorForReleasesAndAllowedForUnsignedFolders(t *testing.T) {
	dir, pub, a := signedFolder(t)
	if err := os.Remove(filepath.Join(dir, datasync.SumsSigFile)); err != nil {
		t.Fatal(err)
	}
	if err := datasync.VerifySums(dir, datasync.ReleaseNamespace, []ed25519.PublicKey{pub}); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("an app release without SHA256SUMS.sig must be refused, got %v", err)
	}
	// The generic static kind may stay unsigned when no signing key is configured.
	if err := a.verifyStaticSigned(dir); err != nil {
		t.Fatalf("an unsigned static folder must still verify by checksums: %v", err)
	}
}

func TestSignatureFileIsACommitFileSoItIsPublishedWithTheList(t *testing.T) {
	if !isCommitFile("SHA256SUMS.sig") || !isCommitFile("sub/SHA256SUMS.sig") {
		t.Fatal("SHA256SUMS.sig must go live together with SHA256SUMS, after the other files")
	}
}
