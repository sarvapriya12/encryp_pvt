package commands_test

// A scanned repository is hostile input: nothing in it may make the scanner
// read or write outside it.

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/commands"
)

const hostileSecret = "Zz9OUTSIDESECRET"

func hostileRun(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	env := &commands.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Getenv: func(string) string { return "" }}
	code = commands.Run(context.Background(), args, env)
	return code, out.String(), errOut.String()
}

func hostileRepo(t *testing.T) (repo, outside string) {
	t.Helper()
	repo, outside = t.TempDir(), filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(filepath.Join(repo, "a.py"), []byte("import hashlib\nhashlib.md5(b'x')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte(hostileSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return repo, outside
}

func hostileLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
}

func TestLinkedSettingsFilesDoNotLeak(t *testing.T) {
	t.Parallel()
	for _, name := range []string{".encryp.yml", ".encrypinv-suppressions"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo, outside := hostileRepo(t)
			hostileLink(t, outside, filepath.Join(repo, name))
			_, out, errOut := hostileRun(t, "scan", repo, "--format", "json")
			if strings.Contains(out+errOut, hostileSecret) {
				t.Errorf("content of a file outside the repository was printed: %s", errOut)
			}
		})
	}
}

func TestBadSettingsLinesAreNotEchoed(t *testing.T) {
	t.Parallel()
	for _, name := range []string{".encryp.yml", ".encrypinv-suppressions"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo, _ := hostileRepo(t)
			if err := os.WriteFile(filepath.Join(repo, name), []byte(hostileSecret+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, errOut := hostileRun(t, "scan", repo)
			if strings.Contains(errOut, hostileSecret) {
				t.Errorf("the bad line is echoed: %s", errOut)
			}
		})
	}
}

func TestOutputDoesNotWriteThroughLink(t *testing.T) {
	t.Parallel()
	for _, flag := range []string{"--output", "--write-baseline"} {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()
			repo, outside := hostileRepo(t)
			link := filepath.Join(repo, "report.json")
			hostileLink(t, outside, link)
			hostileRun(t, "scan", repo, flag, link)
			got, err := os.ReadFile(outside)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != hostileSecret+"\n" {
				t.Errorf("a file behind a link was overwritten")
			}
		})
	}
}

func TestNoColorFlag(t *testing.T) {
	t.Parallel()
	repo, _ := hostileRepo(t)
	if code, _, errOut := hostileRun(t, "scan", repo, "--no-color"); code != 0 {
		t.Errorf("--no-color: exit %d: %s", code, errOut)
	}
}
