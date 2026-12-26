package datasync_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// install.sh must work when the download address has a path
// (ENCRYP_BASE_URL=https://encrypp.com/oss) with or without a trailing slash.
// The test host answers only under /oss and refuses double slashes.
func TestInstallScriptWorksWithAPathInTheBaseAddress(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh is for Linux and macOS; install.ps1 trims the address the same way")
	}
	for _, tool := range []string{"sh", "curl", "tar", "mktemp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}

	const archiveName = "encrypp_linux_amd64.tar.gz"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, n := range []string{"encrypp", "encrypp-inv"} {
		body := []byte("#!/bin/sh\necho " + n + "\n")
		_ = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(body))})
		_, _ = tw.Write(body)
	}
	_ = tw.Close()
	_ = gz.Close()
	archive := buf.Bytes()
	sums := fmt.Sprintf("%x  %s\n", sha256.Sum256(archive), archiveName)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oss/SHA256SUMS":
			_, _ = w.Write([]byte(sums))
		case "/oss/" + archiveName:
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r) // includes "//SHA256SUMS" and a missing /oss
		}
	}))
	defer srv.Close()

	for name, suffix := range map[string]string{"no trailing slash": "/oss", "trailing slash": "/oss/"} {
		t.Run(name, func(t *testing.T) {
			dest := t.TempDir()
			cmd := exec.Command("sh", script)
			cmd.Env = append(os.Environ(),
				"ENCRYP_BASE_URL="+srv.URL+suffix, "ENCRYP_INSTALL_DIR="+dest, "ENCRYP_NO_PATH=1", "HOME="+t.TempDir(), "ENCRYP_OS=linux", "ENCRYP_ARCH=amd64")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("install.sh failed: %v\n%s", err, out)
			}
			for _, n := range []string{"encrypp", "encrypp-inv"} {
				if _, err := os.Stat(filepath.Join(dest, n)); err != nil {
					t.Errorf("%s was not installed: %v", n, err)
				}
			}
		})
	}
}
