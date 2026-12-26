package datasync_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"encrypinv/internal/datasync"
)

// What the installers must do with SHA256SUMS.sig, with a throwaway key:
// install when it is right, refuse when it is wrong, missing or made by
// another key, and carry on (or refuse, when required) without ssh-keygen.

type signedSite struct {
	files   map[string][]byte // served under /oss/
	signers string            // what tools/release writes into the installer
}

func buildSite(t *testing.T, osName, ext string, key ed25519.PrivateKey, trusted ed25519.PublicKey) signedSite {
	t.Helper()
	var archive []byte
	names := []string{"encrypp", "encrypp-inv"}
	if ext == "zip" {
		names = []string{"encrypp.exe", "encrypp-inv.exe"}
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, n := range names {
			w, _ := zw.Create(n)
			w.Write([]byte("fake " + n))
		}
		zw.Close()
		archive = buf.Bytes()
	} else {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, n := range names {
			body := []byte("#!/bin/sh\necho " + n + "\n")
			tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(body))})
			tw.Write(body)
		}
		tw.Close()
		gz.Close()
		archive = buf.Bytes()
	}
	arch := fmt.Sprintf("encrypp_%s_amd64.%s", osName, map[string]string{"zip": "zip", "tgz": "tar.gz"}[ext])
	sums := []byte(fmt.Sprintf("%x  %s\n", sha256.Sum256(archive), arch))
	signers := strings.ReplaceAll(strings.TrimSpace(datasync.AllowedSigners(datasync.ReleaseNamespace, []ed25519.PublicKey{trusted})), "\n", "|")
	return signedSite{files: map[string][]byte{
		"SHA256SUMS":     sums,
		"SHA256SUMS.sig": datasync.SignSSH(datasync.ReleaseNamespace, sums, key),
		arch:             archive,
	}, signers: signers}
}

func (s signedSite) serve(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := s.files[strings.TrimPrefix(r.URL.Path, "/oss/")]; ok && strings.HasPrefix(r.URL.Path, "/oss/") {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// filled copies an installer with the signer list written in, like tools/release does.
func filled(t *testing.T, name, signers string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "scripts", name))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("__SIGNERS__")) {
		t.Fatalf("%s has no signer marker for tools/release to fill", name)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, bytes.ReplaceAll(b, []byte("__SIGNERS__"), []byte(signers)), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInstallersCarryTheNamespaceOfTheSigner(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"install.sh": "SIGN_NAMESPACE=" + datasync.ReleaseNamespace, "install.ps1": "$SignNamespace = '" + datasync.ReleaseNamespace + "'"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s does not carry %q: the signer and the installer would disagree", name, want)
		}
	}
}

// toolsOnPath returns a folder holding links to the tools install.sh needs and
// nothing else, so ssh-keygen is not found.
func toolsOnPath(t *testing.T) string {
	dir := t.TempDir()
	for _, n := range []string{"curl", "tar", "mktemp", "tr", "awk", "sha256sum", "cp", "chmod", "mv", "mkdir", "ln", "rm", "uname", "cat", "gzip", "sed", "dirname", "basename"} {
		p, err := exec.LookPath(n)
		if err != nil {
			continue
		}
		if err := os.Symlink(p, filepath.Join(dir, n)); err != nil {
			t.Skipf("cannot link tools: %v", err)
		}
	}
	return dir
}

func TestInstallShChecksTheSignature(t *testing.T) {
	if runtime.GOOS == "windows" && os.Getenv("ENCRYP_TEST_INSTALL_SH") == "" {
		t.Skip("install.sh is for Linux and macOS (set ENCRYP_TEST_INSTALL_SH=1 to try it with Git's sh)")
	}
	for _, tool := range []string{"sh", "curl", "tar", "mktemp", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	pub, priv := sshKey(t)
	otherPub, otherPriv := sshKey(t)
	sh, _ := exec.LookPath("sh")

	install := func(t *testing.T, site signedSite, env ...string) (string, error, string) {
		srv := site.serve(t)
		script := filled(t, "install.sh", site.signers)
		dest := t.TempDir()
		cmd := exec.Command(sh, script)
		cmd.Env = append(os.Environ(), "ENCRYP_BASE_URL="+srv.URL+"/oss", "ENCRYP_INSTALL_DIR="+dest, "ENCRYP_NO_PATH=1", "HOME="+t.TempDir(), "ENCRYP_OS=linux", "ENCRYP_ARCH=amd64")
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		return string(out), err, dest
	}
	installed := func(dest string) bool { _, err := os.Stat(filepath.Join(dest, "encrypp")); return err == nil }

	t.Run("good signature installs", func(t *testing.T) {
		out, err, dest := install(t, buildSite(t, "linux", "tgz", priv, pub))
		if err != nil || !installed(dest) || !strings.Contains(out, "Signature checked") {
			t.Fatalf("err=%v installed=%v\n%s", err, installed(dest), out)
		}
	})
	t.Run("tampered checksum list is refused", func(t *testing.T) {
		s := buildSite(t, "linux", "tgz", priv, pub)
		s.files["SHA256SUMS"] = append(s.files["SHA256SUMS"], []byte("0000  other\n")...)
		out, err, dest := install(t, s)
		if err == nil || installed(dest) || !strings.Contains(out, "not signed by the Encrypp release key") {
			t.Fatalf("err=%v installed=%v\n%s", err, installed(dest), out)
		}
	})
	t.Run("missing signature is refused", func(t *testing.T) {
		s := buildSite(t, "linux", "tgz", priv, pub)
		delete(s.files, "SHA256SUMS.sig")
		out, err, dest := install(t, s)
		if err == nil || installed(dest) || !strings.Contains(out, "not signed") {
			t.Fatalf("err=%v installed=%v\n%s", err, installed(dest), out)
		}
	})
	t.Run("a signature by another key is refused", func(t *testing.T) {
		s := buildSite(t, "linux", "tgz", otherPriv, pub) // installer trusts pub, list signed by another key
		_ = otherPub
		out, err, dest := install(t, s)
		if err == nil || installed(dest) {
			t.Fatalf("installed with a foreign signature\n%s", out)
		}
	})
	t.Run("without ssh-keygen: notice and install, or refuse when required", func(t *testing.T) {
		bin := toolsOnPath(t)
		s := buildSite(t, "linux", "tgz", priv, pub)
		out, err, dest := install(t, s, "PATH="+bin)
		if err != nil || !installed(dest) || !strings.Contains(out, "ssh-keygen is not installed") {
			t.Fatalf("err=%v installed=%v\n%s", err, installed(dest), out)
		}
		out, err, dest = install(t, s, "PATH="+bin, "ENCRYP_REQUIRE_SIGNATURE=1")
		if err == nil || installed(dest) || !strings.Contains(out, "ENCRYP_REQUIRE_SIGNATURE=1") {
			t.Fatalf("required signature was not enforced: err=%v\n%s", err, out)
		}
	})
}

func TestInstallPs1ChecksTheSignature(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("install.ps1 is for Windows")
	}
	ps, err := exec.LookPath("powershell")
	if err != nil {
		t.Skip("powershell is not installed")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	pub, priv := sshKey(t)

	install := func(t *testing.T, site signedSite) (string, error, string) {
		srv := site.serve(t)
		script := filled(t, "install.ps1", site.signers)
		dest := t.TempDir()
		// A temporary folder with a space in its name, as on many Windows machines.
		tmp := filepath.Join(t.TempDir(), "with space")
		if err := os.MkdirAll(tmp, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script)
		cmd.Env = append(os.Environ(), "ENCRYP_BASE_URL="+srv.URL+"/oss", "ENCRYP_INSTALL_DIR="+dest, "ENCRYP_NO_PATH=1", "TEMP="+tmp, "TMP="+tmp)
		out, err := cmd.CombinedOutput()
		return string(out), err, dest
	}
	installed := func(dest string) bool { _, err := os.Stat(filepath.Join(dest, "encrypp.exe")); return err == nil }

	t.Run("good signature installs", func(t *testing.T) {
		out, err, dest := install(t, buildSite(t, "windows", "zip", priv, pub))
		if err != nil || !installed(dest) || !strings.Contains(out, "Signature checked") {
			t.Fatalf("err=%v installed=%v\n%s", err, installed(dest), out)
		}
	})
	t.Run("tampered checksum list is refused", func(t *testing.T) {
		s := buildSite(t, "windows", "zip", priv, pub)
		s.files["SHA256SUMS"] = append(s.files["SHA256SUMS"], []byte("0000  other\n")...)
		out, err, dest := install(t, s)
		if err == nil || installed(dest) || !strings.Contains(out, "not signed by the Encrypp release key") {
			t.Fatalf("err=%v installed=%v\n%s", err, installed(dest), out)
		}
	})
	t.Run("missing signature is refused", func(t *testing.T) {
		s := buildSite(t, "windows", "zip", priv, pub)
		delete(s.files, "SHA256SUMS.sig")
		out, err, dest := install(t, s)
		if err == nil || installed(dest) {
			t.Fatalf("err=%v installed=%v\n%s", err, installed(dest), out)
		}
	})
}
