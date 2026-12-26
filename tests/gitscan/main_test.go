package gitscan_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The test binary doubles as a fake git program: with GITSCAN_FAKE_GIT set it
// answers like git talking to GitHub, so the login flow can be tested without
// a network. GITSCAN_FAKE_TOKEN is the token the "server" accepts and
// GITSCAN_FAKE_LOG is a file that receives one line per call.
func TestMain(m *testing.M) {
	if os.Getenv("GITSCAN_FAKE_GIT") != "" {
		os.Exit(fakeGit(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fakeGit(args []string) int {
	if log := os.Getenv("GITSCAN_FAKE_LOG"); log != "" {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err == nil {
			fmt.Fprintf(f, "ARGS %q\nHEADER %s\n", args, os.Getenv("GIT_CONFIG_VALUE_0"))
			f.Close()
		}
	}
	has := func(s string) bool {
		for _, a := range args {
			if a == s {
				return true
			}
		}
		return false
	}
	if has("--version") {
		fmt.Println("git version " + envOr("GITSCAN_FAKE_VERSION", "2.47.1.windows.1"))
		return 0
	}
	want := os.Getenv("GITSCAN_FAKE_TOKEN")
	given := os.Getenv("GIT_CONFIG_VALUE_0")
	switch {
	case os.Getenv("GITSCAN_FAKE_MODE") == "missing":
		fmt.Fprintln(os.Stderr, "remote: Repository not found.\nfatal: repository 'https://github.com/o/r.git/' not found")
		return 128
	case os.Getenv("GITSCAN_FAKE_MODE") == "hang":
		time.Sleep(time.Minute)
		return 0
	case os.Getenv("GITSCAN_FAKE_MODE") == "offline":
		fmt.Fprintln(os.Stderr, "fatal: unable to access 'https://github.com/o/r.git/': Could not resolve host: github.com")
		return 128
	case want != "" && given == "":
		fmt.Fprintln(os.Stderr, "fatal: could not read Username for 'https://github.com': terminal prompts disabled")
		return 128
	case want != "" && !strings.Contains(given, base64Of("x-access-token:"+want)):
		fmt.Fprintln(os.Stderr, "remote: Invalid username or password.\nfatal: Authentication failed for 'https://github.com/o/r.git/'")
		return 128
	}
	if has("clone") {
		dest := args[len(args)-1]
		if err := os.MkdirAll(dest, 0o755); err != nil {
			return 1
		}
		_ = os.WriteFile(dest+"/a.py", []byte("import hashlib\nhashlib.md5(b'x')\n"), 0o644)
	}
	return 0
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
