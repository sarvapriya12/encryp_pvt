package datasync_test

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/datasync"
)

func sshKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := datasync.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestSSHSignatureRoundTripAndRejections(t *testing.T) {
	t.Parallel()
	pub, priv := sshKey(t)
	otherPub, _ := sshKey(t)
	msg := []byte("aaa  file1\nbbb  file2\n")
	sig := datasync.SignSSH("encrypp-release", msg, priv)
	keys := []ed25519.PublicKey{pub}

	if err := datasync.VerifySSH("encrypp-release", msg, sig, keys); err != nil {
		t.Fatalf("good signature refused: %v", err)
	}
	if err := datasync.VerifySSH("encrypp-release", msg, bytes.ReplaceAll(sig, []byte("\n"), []byte("\r\n")), keys); err != nil {
		t.Fatalf("CRLF line ends (a file saved on Windows) must still verify: %v", err)
	}
	for name, tc := range map[string]struct {
		ns   string
		msg  []byte
		sig  []byte
		keys []ed25519.PublicKey
	}{
		"tampered message": {"encrypp-release", append(append([]byte{}, msg...), 'x'), sig, keys},
		"wrong namespace":  {"other-product", msg, sig, keys},
		"untrusted key":    {"encrypp-release", msg, sig, []ed25519.PublicKey{otherPub}},
		"no keys":          {"encrypp-release", msg, sig, nil},
		"garbage":          {"encrypp-release", msg, []byte("hello"), keys},
		"truncated":        {"encrypp-release", msg, sig[:len(sig)/2], keys},
		"empty":            {"encrypp-release", msg, nil, keys},
	} {
		if err := datasync.VerifySSH(tc.ns, tc.msg, tc.sig, tc.keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSSHFingerprintAndAuthorizedKeyShape(t *testing.T) {
	t.Parallel()
	pub, _ := sshKey(t)
	if k := datasync.AuthorizedKey(pub); !strings.HasPrefix(k, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA") {
		t.Fatalf("authorized key: %q", k)
	}
	if f := datasync.Fingerprint(pub); !strings.HasPrefix(f, "SHA256:") || len(f) != len("SHA256:")+43 {
		t.Fatalf("fingerprint: %q", f)
	}
	line := datasync.AllowedSigners("encrypp-release", []ed25519.PublicKey{pub})
	if !strings.HasPrefix(line, `encrypp-release namespaces="encrypp-release" ssh-ed25519 `) || !strings.HasSuffix(line, "\n") {
		t.Fatalf("allowed signers line: %q", line)
	}
}

// The real tool must accept what we sign and reject what we tamper with. It
// skips where ssh-keygen is not installed (some Linux containers).
func TestSSHSignatureIsAcceptedByRealSSHKeygen(t *testing.T) {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	pub, priv := sshKey(t)
	dir := t.TempDir()
	msg := []byte("abc  one\ndef  two\n")
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("signers", []byte(datasync.AllowedSigners("encrypp-release", []ed25519.PublicKey{pub})))
	write("SHA256SUMS.sig", datasync.SignSSH("encrypp-release", msg, priv))
	verify := func(ns string, data []byte) error {
		cmd := exec.Command(bin, "-Y", "verify", "-f", "signers", "-I", "encrypp-release", "-n", ns, "-s", "SHA256SUMS.sig")
		cmd.Dir, cmd.Stdin = dir, bytes.NewReader(data)
		return cmd.Run()
	}
	if err := verify("encrypp-release", msg); err != nil {
		t.Fatalf("ssh-keygen refused our signature: %v", err)
	}
	if verify("encrypp-release", append(msg, 'x')) == nil {
		t.Error("ssh-keygen accepted a tampered message")
	}
	if verify("other-product", msg) == nil {
		t.Error("ssh-keygen accepted the wrong namespace")
	}
}

func FuzzVerifySSH(f *testing.F) {
	pub, priv, _ := datasync.GenerateKey()
	f.Add(datasync.SignSSH("ns", []byte("m"), priv), []byte("m"))
	f.Add([]byte("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"), []byte(""))
	f.Fuzz(func(t *testing.T, sig, msg []byte) {
		_ = datasync.VerifySSH("ns", msg, sig, []ed25519.PublicKey{pub}) // must not panic
	})
}
