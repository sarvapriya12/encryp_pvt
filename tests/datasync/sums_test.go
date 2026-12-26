package datasync_test

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"encrypinv/internal/datasync"
)

func TestSignSumsRoundTripAndNamespace(t *testing.T) {
	pub, priv, err := datasync.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, datasync.SumsFile), []byte("00  a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := datasync.SignSums(dir, datasync.ReleaseNamespace, priv); err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{pub}
	if err := datasync.VerifySums(dir, datasync.ReleaseNamespace, keys); err != nil {
		t.Fatal(err)
	}
	if err := datasync.VerifySums(dir, "another-product", keys); err == nil {
		t.Fatal("a signature made for one product must not verify for another")
	}
	if err := os.WriteFile(filepath.Join(dir, datasync.SumsFile), []byte("11  a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := datasync.VerifySums(dir, datasync.ReleaseNamespace, keys); err == nil {
		t.Fatal("a changed checksum list must not verify")
	}
}
