package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/datasync"
)

func TestInstallersGetTheSignerListAndTheAddress(t *testing.T) {
	_, priv, err := datasync.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := datasync.MarshalPrivateKeyPEM(priv)
	keyFile := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(keyFile, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	signers, err := signerLines(datasync.ReleaseNamespace, keyFile, "")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(datasync.AllowedSigners(datasync.ReleaseNamespace, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}))
	if signers != want || strings.Contains(signers, "\n") {
		t.Fatalf("signer list %q, want the one-line form of %q", signers, want)
	}
	if strings.Contains(signers, "PRIVATE") {
		t.Fatal("a private key leaked into the signer list")
	}

	t.Chdir(filepath.Join("..", ".."))
	out := t.TempDir()
	if err := writeInstallers(out, "https://example.org/oss/", signers); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"install.sh", "install.ps1"} {
		b, _ := os.ReadFile(filepath.Join(out, n))
		s := string(b)
		if strings.Contains(s, "__SIGNERS__") || strings.Contains(s, "__BASE_URL__") {
			t.Errorf("%s still has a marker", n)
		}
		if !strings.Contains(s, signers) || !strings.Contains(s, "https://example.org/oss") {
			t.Errorf("%s lacks the signer list or the address", n)
		}
	}
}

func TestNoKeyMeansNoSignerListAndMarkersStay(t *testing.T) {
	if s, err := signerLines(datasync.ReleaseNamespace, "", ""); s != "" || err != nil {
		t.Fatalf("got %q, %v", s, err)
	}
	t.Chdir(filepath.Join("..", ".."))
	out := t.TempDir()
	if err := writeInstallers(out, "", ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(out, "install.sh"))
	if !strings.Contains(string(b), "__SIGNERS__") {
		t.Error("a developer build must keep the marker so the gate can refuse to deploy it")
	}
}
