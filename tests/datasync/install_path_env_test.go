package datasync_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// What the installers do about PATH, so that nobody has to open a new terminal.
// The Windows registry is never touched here (ENCRYP_NO_PATH=1); the PATH change
// itself was checked by hand, see docs/brain.md.

// install.ps1 run with `iex` inside a window the person already has: it must
// leave no variables or functions behind, and a failure must print a message
// and leave the window open.
func TestInstallPs1RunInsideAnOpenWindow(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("install.ps1 is for Windows")
	}
	ps, err := exec.LookPath("powershell")
	if err != nil {
		t.Skip("powershell is not installed")
	}
	pub, priv := sshKey(t)
	site := buildSite(t, "windows", "zip", priv, pub)
	srv := site.serve(t)
	script := filled(t, "install.ps1", site.signers)

	// The marker words are written in two pieces so the echo of the typed command does not contain them.
	// The commands are typed to a PowerShell that has no -Command or -File, like an open window.
	window := func(t *testing.T, env ...string) string {
		dest := t.TempDir()
		cmd := exec.Command(ps, "-NoProfile", "-NonInteractive")
		cmd.Env = append(os.Environ(), "ENCRYP_INSTALL_DIR="+dest, "ENCRYP_NO_PATH=1")
		cmd.Env = append(cmd.Env, env...)
		cmd.Stdin = strings.NewReader("$s = Get-Content -Raw '" + script + "'\n" +
			"iex $s\n" +
			"if (Get-Variable Product,dest,base -ErrorAction SilentlyContinue) { 'LEAK' + 'ED-VARIABLE' }\n" +
			"if (Get-Command Install-Encrypp,Install-EncryppCore,Test-OwnProcess -ErrorAction SilentlyContinue) { 'LEAK' + 'ED-FUNCTION' }\n" +
			"'WINDOW-STILL-' + 'OPEN'\n")
		out, _ := cmd.CombinedOutput()
		return string(out) + "\ndest=" + dest
	}

	t.Run("a good install leaves the window as it was", func(t *testing.T) {
		out := window(t, "ENCRYP_BASE_URL="+srv.URL+"/oss")
		dest := out[strings.LastIndex(out, "dest=")+5:]
		if _, err := os.Stat(filepath.Join(dest, "encrypp.exe")); err != nil || !strings.Contains(out, "WINDOW-STILL-OPEN") || strings.Contains(out, "LEAKED") {
			t.Fatalf("err=%v\n%s", err, out)
		}
	})
	t.Run("a failure prints a message and does not close the window", func(t *testing.T) {
		out := window(t, "ENCRYP_BASE_URL="+srv.URL+"/nothing-here")
		if !strings.Contains(out, "Encrypp install failed") || !strings.Contains(out, "WINDOW-STILL-OPEN") || strings.Contains(out, "LEAKED") {
			t.Fatalf("%s", out)
		}
	})
}

// install.sh cannot change the PATH of the terminal that started it (a child
// process never can), so it installs into a folder that is already on the PATH
// when there is one, and otherwise writes the PATH line into the shell's start-up
// file once.
func TestInstallShPathHandling(t *testing.T) {
	if runtime.GOOS == "windows" && os.Getenv("ENCRYP_TEST_INSTALL_SH") == "" {
		t.Skip("install.sh is for Linux and macOS (set ENCRYP_TEST_INSTALL_SH=1 to try it with Git's sh)")
	}
	for _, tool := range []string{"sh", "curl", "tar", "mktemp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	pub, priv := sshKey(t)
	site := buildSite(t, "linux", "tgz", priv, pub)
	srv := site.serve(t)
	script := filled(t, "install.sh", site.signers)
	sh, _ := exec.LookPath("sh")

	// run installs with a home folder of its own; extraPath goes in front of PATH.
	run := func(t *testing.T, home, shell string, extra []string, env ...string) string {
		cmd := exec.Command(sh, script)
		path := strings.Join(append(extra, os.Getenv("PATH")), string(os.PathListSeparator))
		cmd.Env = append(os.Environ(), "HOME="+home, "SHELL="+shell, "PATH="+path, "ENCRYP_BASE_URL="+srv.URL+"/oss", "ENCRYP_OS=linux", "ENCRYP_ARCH=amd64")
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install failed: %v\n%s", err, out)
		}
		return string(out)
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }

	t.Run("a folder that is already on the PATH is used and no file is changed", func(t *testing.T) {
		home := t.TempDir()
		bin := filepath.Join(home, "bin")
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		out := run(t, home, "/bin/bash", []string{bin})
		if !exists(filepath.Join(bin, "encrypp")) || exists(filepath.Join(home, ".local", "bin", "encrypp")) {
			t.Fatalf("not installed into the folder on the PATH\n%s", out)
		}
		if exists(filepath.Join(home, ".bashrc")) || exists(filepath.Join(home, ".profile")) || !strings.Contains(out, "Type: encrypp") {
			t.Fatalf("changed a start-up file, or did not say it is ready\n%s", out)
		}
	})
	t.Run("otherwise the PATH line is written once, for the shell in use", func(t *testing.T) {
		for shell, rc := range map[string]string{"/bin/bash": ".bashrc", "/usr/bin/zsh": ".zshrc", "/bin/dash": ".profile"} {
			home := t.TempDir()
			run(t, home, shell, nil)
			out := run(t, home, shell, nil) // twice: still one line
			line := `export PATH="` + filepath.Join(home, ".local", "bin") + `:$PATH"`
			got := read(filepath.Join(home, rc))
			if strings.Count(got, line) != 1 {
				t.Fatalf("%s: want the PATH line once in %s, got %q", shell, rc, got)
			}
			if !strings.Contains(out, "this terminal") {
				t.Fatalf("%s: the message does not say what to do in this terminal\n%s", shell, out)
			}
		}
	})
	t.Run("ENCRYP_NO_PATH=1 leaves every file alone", func(t *testing.T) {
		home := t.TempDir()
		run(t, home, "/bin/bash", nil, "ENCRYP_NO_PATH=1")
		if exists(filepath.Join(home, ".bashrc")) || exists(filepath.Join(home, ".profile")) {
			t.Fatal("wrote a start-up file with ENCRYP_NO_PATH=1")
		}
	})
}
