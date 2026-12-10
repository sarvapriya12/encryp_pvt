package core_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/verify"
)

// verifyFakeEngine is a stand-in for the proof engine, compiled by the test. It
// accepts `prove --file X --func F --evidence-dir D ...` and behaves as
// FAKE_MODE says. It is never given real code to prove.
const verifyFakeEngine = `package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	var file, fn, dir string
	a := os.Args[1:]
	if len(a) == 0 || a[0] != "prove" {
		fmt.Fprintln(os.Stderr, "usage")
		os.Exit(2)
	}
	for i := 1; i+1 < len(a); i++ {
		switch a[i] {
		case "--file":
			file = a[i+1]
		case "--func":
			fn = a[i+1]
		case "--evidence-dir":
			dir = a[i+1]
		}
	}
	if log := os.Getenv("FAKE_LOG"); log != "" {
		os.WriteFile(log, []byte(strings.Join(os.Args[1:], "\n")+"\n--env--\n"+strings.Join(os.Environ(), "\n")), 0o644)
	}
	switch os.Getenv("FAKE_MODE") {
	case "hang":
		time.Sleep(time.Hour)
	case "flood":
		buf := []byte(strings.Repeat("x", 1<<16))
		for {
			if _, err := os.Stdout.Write(buf); err != nil {
				return
			}
		}
	case "fail":
		fmt.Fprintln(os.Stderr, "boom\nsecond line")
		os.Exit(2)
	case "empty":
		return
	case "race":
		f, _ := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString("# changed during the run\n")
		f.Close()
	}
	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])
	if os.Getenv("FAKE_MODE") == "stale" {
		h = strings.Repeat("0", 64)
	}
	sym := fn
	if os.Getenv("FAKE_MODE") == "other-func" {
		sym = "something_else"
	}
	doc := fmt.Sprintf(` + "`" + `{
  "schema_version": "0.6",
  "spec": {"id": "sha1.compress", "version": "1", "fingerprint": "%s", "algorithm": "SHA-1", "variant": "FIPS 180-4", "scope": "compress"},
  "contract": "sha1-fips180-4-compress",
  "target": {"dir": %q, "symbol": %q, "language": "python", "file_hashes": ["%s:%s"]},
  "status": "proved",
  "obligations": [{"id": "output:state_out#0", "kind": "output:state_out", "status": "proved"}],
  "verified_claim": "SHA-1 compression function"
}
` + "`" + `, strings.Repeat("ab", 32), file, sym, filepath.Base(file), h)
	os.WriteFile(filepath.Join(dir, "fake.json"), []byte(doc), 0o644)
}
`

func verifyBuildFake(t *testing.T) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		cand := filepath.Join(runtime.GOROOT(), "bin", "go")
		if runtime.GOOS == "windows" {
			cand += ".exe"
		}
		if _, e := os.Stat(cand); e != nil {
			t.Skip("no go tool chain to build the fake engine")
		}
		goBin = cand
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(verifyFakeEngine), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fakeengine\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "fakeengine")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	cmd := exec.Command(goBin, "build", "-o", exe, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the fake engine: %v\n%s", err, out)
	}
	return exe
}

func verifyExternalEnv(mode, log string) []string {
	env := []string{"FAKE_MODE=" + mode}
	if log != "" {
		env = append(env, "FAKE_LOG="+log)
	}
	for _, k := range []string{"SystemRoot", "SYSTEMROOT", "PATH", "TEMP", "TMP"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func TestVerifyExternalRunner(t *testing.T) {
	bin := verifyBuildFake(t)
	t.Setenv("VERIFY_SECRET_PROBE", "must-not-reach-the-child")
	repo := t.TempDir()
	srcBytes := []byte("def compress(state, block):\n    return state\n")
	srcPath := filepath.Join(repo, "src", "sha1.py")
	reset := func() {
		os.MkdirAll(filepath.Dir(srcPath), 0o755)
		if err := os.WriteFile(srcPath, srcBytes, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(repo, filepath.FromSlash(p))) }
	f := verifyFinding("src/sha1.py", "compress", "SHA-1")
	run := func(mode string, mod func(*verify.External)) (*verify.Verified, error) {
		reset()
		e := verify.External{Binary: bin, Timeout: 20 * time.Second, Env: verifyExternalEnv(mode, ""), TempDir: t.TempDir()}
		if mod != nil {
			mod(&e)
		}
		return e.Prove(context.Background(), repo, f, read)
	}

	t.Run("success is validated like a file", func(t *testing.T) {
		log := filepath.Join(t.TempDir(), "log.txt")
		v, err := run("ok", func(e *verify.External) {
			e.Env = verifyExternalEnv("ok", log)
			e.ExtraArgs = []string{"--z3", "z3.exe"}
		})
		if err != nil {
			t.Fatal(err)
		}
		if !v.External || v.Scope != "SHA-1 compression function" || v.ModelID != "sha1.compress" || !strings.HasPrefix(v.EvidenceID, "ev-") {
			t.Errorf("verified = %+v", v)
		}
		fs := []finding.Finding{f}
		verify.Apply(&fs[0], *v)
		if fs[0].Evidence != "verified" || !strings.HasPrefix(fs[0].Detail, "verified (external run): ") {
			t.Errorf("finding = %+v", fs[0])
		}
		b, _ := os.ReadFile(log)
		got := string(b)
		for _, want := range []string{"prove\n--file\n", "--func\ncompress\n", "--evidence-dir\n", "--z3\nz3.exe", "GOPROXY=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0"} {
			if !strings.Contains(got, want) {
				t.Errorf("the engine was not called with %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "VERIFY_SECRET_PROBE") {
			t.Error("the child inherited the process environment")
		}
	})
	t.Run("evidence for other bytes is refused", func(t *testing.T) {
		if v, err := run("stale", nil); v != nil || !errors.Is(err, verify.ErrNoProof) || !strings.Contains(err.Error(), "source changed since the proof") {
			t.Errorf("v=%v err=%v", v, err)
		}
	})
	t.Run("file changed during the run is refused", func(t *testing.T) {
		if v, err := run("race", nil); v != nil || !errors.Is(err, verify.ErrNoProof) {
			t.Errorf("v=%v err=%v", v, err)
		}
	})
	t.Run("evidence for another function is refused", func(t *testing.T) {
		if v, err := run("other-func", nil); v != nil || !errors.Is(err, verify.ErrNoProof) {
			t.Errorf("v=%v err=%v", v, err)
		}
	})
	t.Run("exit 0 with no evidence proves nothing", func(t *testing.T) {
		if v, err := run("empty", nil); v != nil || !errors.Is(err, verify.ErrNoProof) {
			t.Errorf("v=%v err=%v", v, err)
		}
	})
	t.Run("evidence rejected by a pin is refused", func(t *testing.T) {
		v, err := run("ok", func(e *verify.External) {
			e.Options = verify.Options{Pins: map[string]string{"sha1.compress": strings.Repeat("0", 64)}}
		})
		if v != nil || !errors.Is(err, verify.ErrNoProof) || !strings.Contains(err.Error(), "pinned fingerprint") {
			t.Errorf("v=%v err=%v", v, err)
		}
	})
	t.Run("failure", func(t *testing.T) {
		v, err := run("fail", nil)
		if v != nil || err == nil || !strings.Contains(err.Error(), "boom") || strings.Contains(err.Error(), "second line") {
			t.Errorf("v=%v err=%v", v, err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		start := time.Now()
		v, err := run("hang", func(e *verify.External) { e.Timeout = 500 * time.Millisecond })
		if v != nil || err == nil || !strings.Contains(err.Error(), "did not finish") {
			t.Errorf("v=%v err=%v", v, err)
		}
		if d := time.Since(start); d > 15*time.Second {
			t.Errorf("took %s to stop a hung run", d)
		}
	})
	t.Run("output limit", func(t *testing.T) {
		start := time.Now()
		v, err := run("flood", func(e *verify.External) { e.MaxOutput = 64 << 10 })
		if v != nil || err == nil || !strings.Contains(err.Error(), "bytes of output") {
			t.Errorf("v=%v err=%v", v, err)
		}
		if d := time.Since(start); d > 15*time.Second {
			t.Errorf("took %s to stop a flooding run", d)
		}
	})
	t.Run("caller cancellation", func(t *testing.T) {
		reset()
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(300 * time.Millisecond); cancel() }()
		e := verify.External{Binary: bin, Timeout: time.Minute, Env: verifyExternalEnv("hang", ""), TempDir: t.TempDir()}
		if v, err := e.Prove(ctx, repo, f, read); v != nil || !errors.Is(err, context.Canceled) {
			t.Errorf("v=%v err=%v", v, err)
		}
	})
	t.Run("refusals before anything runs", func(t *testing.T) {
		bad := map[string]func(*verify.External, *finding.Finding){
			"no binary":         func(e *verify.External, _ *finding.Finding) { e.Binary = "" },
			"missing binary":    func(e *verify.External, _ *finding.Finding) { e.Binary = filepath.Join(repo, "nope") },
			"binary is a dir":   func(e *verify.External, _ *finding.Finding) { e.Binary = repo },
			"evidence redirect": func(e *verify.External, _ *finding.Finding) { e.ExtraArgs = []string{"--evidence-dir=/tmp/x"} },
			"file redirect":     func(e *verify.External, _ *finding.Finding) { e.ExtraArgs = []string{"--file", "/etc/passwd"} },
			"c source":          func(_ *verify.External, f *finding.Finding) { f.File = "src/a.c" },
			"flag-like func":    func(_ *verify.External, f *finding.Finding) { f.Function = "--z3" },
			"absolute file":     func(_ *verify.External, f *finding.Finding) { f.File = "/src/sha1.py" },
			"unresolved":        func(_ *verify.External, f *finding.Finding) { f.Status = finding.StatusUnknown },
		}
		for name, mod := range bad {
			reset()
			e := verify.External{Binary: bin, Env: verifyExternalEnv("ok", ""), TempDir: t.TempDir()}
			ff := f
			mod(&e, &ff)
			if v, err := e.Prove(context.Background(), repo, ff, read); v != nil || err == nil {
				t.Errorf("%s: v=%v err=%v", name, v, err)
			}
		}
	})
	t.Run("temporary evidence is removed", func(t *testing.T) {
		tmp := t.TempDir()
		if _, err := run("ok", func(e *verify.External) { e.TempDir = tmp }); err != nil {
			t.Fatal(err)
		}
		if es, _ := os.ReadDir(tmp); len(es) != 0 {
			t.Errorf("left behind: %v", es)
		}
	})
}
